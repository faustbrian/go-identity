package postgres

import (
	"context"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// decoyGuardBody is guard_otp_decoy_challenge's exact installed body, which
// readiness compares so a changed or replaced guard fails closed.
func decoyGuardBody() string {
	const marker = "$guard$"
	start := strings.Index(decoyChallengeSchemaSQL, marker) + len(marker)
	end := strings.Index(decoyChallengeSchemaSQL[start:], marker)
	return decoyChallengeSchemaSQL[start : start+end]
}

// RequireDecoyStorage verifies DecoyChallengeMigrationSource in schema, and
// only that source's shape: the decoy column, guard_otp_decoy_challenge's
// exact body, its decoy guard trigger, the challenge
// guard split into INSERT/UPDATE and a conditional DELETE trigger. Anything
// else is ErrUnavailable; the pool is borrowed.
func RequireDecoyStorage(ctx context.Context, pool *database.Pool, schema string) error {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validSchema(schema) {
		return identity.InvalidInputError{Field: "otp_decoy_storage"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	quoted := pgx.Identifier{schema}.Sanitize()
	var ok bool
	err := pool.Raw().QueryRow(call, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=pg_catalog.to_regclass($1||'.challenges') AND a.attname='decoy'
  AND a.atttypid='boolean'::pg_catalog.regtype AND a.attnotnull AND NOT a.attisdropped)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure($1||'.guard_otp_decoy_challenge()') AND p.prosrc=$2)
 AND (SELECT count(*) FROM (VALUES
  ('otp_challenge_decoy_challenge_guard','guard_otp_decoy_challenge',23,false),
  ('otp_challenge_guard','guard_challenge',23,false),
  ('otp_challenge_delete_guard','guard_challenge',11,true)
 ) required(name,fn,kind,conditional) WHERE EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass($1||'.challenges') AND t.tgname=required.name
  AND t.tgfoid=pg_catalog.to_regprocedure($1||'.'||required.fn||'()') AND NOT t.tgisinternal AND t.tgenabled IN('O','A')
  AND t.tgtype=required.kind AND (t.tgqual IS NOT NULL)=required.conditional))=3`,
		quoted, decoyGuardBody()).Scan(&ok)
	if err != nil {
		return challengeFailure(call)
	}
	if !ok {
		return ErrUnavailable
	}
	return nil
}

// PurgeExpiredOTPDecoys deletes at most limit (1..256) decoy challenges whose
// expiry is past the retention grace, oldest first, skipping rows another
// purge holds. It never touches a real challenge: the database refuses that
// DELETE. Worker-only; the pool is borrowed and at most two bounded
// statements run, one for issued decoys and one for terminal ones.
func PurgeExpiredOTPDecoys(ctx context.Context, pool *database.Pool, schema string, limit int) (int, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validSchema(schema) || limit < 1 || limit > 256 {
		return 0, identity.InvalidInputError{Field: "otp_decoy_purge"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	quoted := pgx.Identifier{schema}.Sanitize()
	// A decoy is either still issued or terminal (exhausted, expired or
	// revoked); each statement reads the existing partial index for its state.
	purged := 0
	for _, branch := range []string{
		`state='issued' AND decoy AND expires_at < pg_catalog.clock_timestamp() - ` + decoyGraceSQL + ` ORDER BY expires_at,tenant_id,challenge_id`,
		`state IN('finalized','released','expired','revoked','exhausted') AND decoy AND expires_at < pg_catalog.clock_timestamp() - ` + decoyGraceSQL + ` ORDER BY terminal_at,tenant_id,challenge_id`,
	} {
		if purged >= limit {
			break
		}
		tag, err := pool.Raw().Exec(call, `DELETE FROM `+quoted+`.challenges c USING (
 SELECT tenant_id,challenge_id FROM `+quoted+`.challenges WHERE `+branch+` LIMIT $1 FOR UPDATE SKIP LOCKED) expired
 WHERE (c.tenant_id,c.challenge_id)=(expired.tenant_id,expired.challenge_id)`, limit-purged)
		if err != nil {
			return purged, challengeFailure(call)
		}
		purged += int(tag.RowsAffected())
	}
	return purged, nil
}

// issueDecoy persists a never-delivered decoy challenge for a suppressed send.
// It takes issuance's locks in issuance's order and writes through the same
// persistIssuance as a real send, so the family charge, predecessor
// replacement and challenge row match; the row is marked decoy so the database
// refuses to let it verify.
func (p *Contributor) issueDecoy(ctx context.Context, w kernel.Work, request sendRequestRecord, binding identity.CommandBinding, recheck func() error) error {
	continuation, err := request.continuation.Bindings()
	if err != nil {
		return ErrInvalidCommand
	}
	scope := continuation.Scope
	query := func(ctx context.Context, sql string, args ...any) (challengeRows, error) {
		return w.Query(ctx, sql, args...)
	}
	if err := p.lockout.initializeLockouts(ctx, query, w.Exec, p.schema, scope); err != nil {
		return err
	}
	if _, _, err := p.lockout.loadLockouts(ctx, query, p.schema, scope); err != nil {
		return err
	}
	if err := p.lockout.initializeSendFamily(ctx, query, w.Exec, p.schema, scope); err != nil {
		return err
	}
	family, err := p.lockout.loadSendFamily(ctx, query, p.schema, scope)
	if err != nil {
		return err
	}
	if err := recheck(); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	profile, _, err := request.policy.Bindings()
	if err != nil {
		return ErrInvalidCommand
	}
	expires := now.Add(profile.TTL)
	if request.expiresAt.Before(expires) {
		expires = request.expiresAt
	}
	draft, err := otp.NewDecoyChallenge(ctx, p.codec.verifier, request.continuation, request.policy, now, expires)
	if err != nil {
		return ErrInvalidCommand
	}
	// The suppressed command records no recipient, so its binding carries the
	// record-free suppressed schema. The decoy row is the challenge a real send
	// of that same command would write: issuance schema, challenge as record.
	subject := identity.FeatureSubjectUser
	if binding.UserID == "" {
		subject = identity.FeatureSubjectAnonymousFlow
	}
	issued := binding
	issued.SchemaID, issued.SchemaVersion, issued.RecordID = issuanceOperation(subject).SchemaID, issuanceOperation(subject).SchemaVersion, scope.ChallengeID
	return p.lockout.persistIssuance(ctx, query, w.Exec, p.codec, family, draft, issued, now, true)
}
