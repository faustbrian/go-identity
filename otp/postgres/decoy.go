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
	"github.com/jackc/pgx/v5/pgtype"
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
// guard split into INSERT/UPDATE, a conditional DELETE trigger and the purge
// watermark table. Anything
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
  AND t.tgtype=required.kind AND (t.tgqual IS NOT NULL)=required.conditional))=3
 AND pg_catalog.to_regclass($1||'.otp_decoy_purge_cursors') IS NOT NULL`,
		quoted, decoyGuardBody()).Scan(&ok)
	if err != nil {
		return challengeFailure(call)
	}
	if !ok {
		return ErrUnavailable
	}
	return nil
}

// PurgeExpiredOTPDecoys reads at most limit (1..256) challenges per state
// branch, issued by expires_at and terminal by terminal_at, starting after
// that branch's persisted watermark, and deletes the decoys among them whose
// expiry is past the retention grace. Real challenges are permanent, so the
// watermark advances past every row a page read, in the same transaction as
// its deletes; no page rereads them and every decoy is reached in order. A
// terminal row is read only once terminal_at is past grace plus the longest
// code TTL, which puts its expiry past grace too. Concurrent purges serialize
// on the watermark. It returns the decoys deleted; the database refuses to
// delete a real challenge. Worker-only; the pool is borrowed. The watermark
// walks every retiring challenge, real or decoy, so run it often enough that
// limit per call keeps up with all challenges passing their grace.
func PurgeExpiredOTPDecoys(ctx context.Context, pool *database.Pool, schema string, limit int) (int, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validSchema(schema) || limit < 1 || limit > 256 {
		return 0, identity.InvalidInputError{Field: "otp_decoy_purge"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	quoted := pgx.Identifier{schema}.Sanitize()
	purged := 0
	for _, branch := range []struct {
		id         int16
		key, where string
	}{
		{1, "expires_at", `state='issued' AND expires_at < pg_catalog.clock_timestamp() - ` + decoyGraceSQL},
		{2, "terminal_at", `state IN('finalized','released','expired','revoked','exhausted') AND terminal_at < pg_catalog.clock_timestamp() - ` + decoyGraceSQL + ` - ` + decoyMaximumTTLSQL},
	} {
		n, err := purgeDecoyPage(call, pool, quoted, branch.id, branch.key, branch.where, limit)
		if err != nil {
			return purged, challengeFailure(call)
		}
		purged += n
	}
	return purged, nil
}

// decoyMaximumTTLSQL is otp's longest code TTL: a challenge's expiry is at
// most this long after it turned terminal.
const decoyMaximumTTLSQL = `interval '10 minutes'`

func purgeDecoyPage(ctx context.Context, pool *database.Pool, quoted string, branch int16, key, where string, limit int) (int, error) {
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var cursor pgtype.Timestamptz
	var tenant, challenge string
	if err := tx.QueryRow(ctx, `SELECT position_at,tenant_id,challenge_id FROM `+quoted+`.otp_decoy_purge_cursors WHERE branch=$1 FOR UPDATE`, branch).Scan(&cursor, &tenant, &challenge); err != nil {
		return 0, err
	}
	var deleted int
	if err := tx.QueryRow(ctx, `WITH page AS MATERIALIZED (
 SELECT tenant_id,challenge_id,`+key+` AS position_at,decoy FROM `+quoted+`.challenges
 WHERE `+where+` AND (`+key+`,tenant_id,challenge_id) > ($2::timestamptz,$3::text,$4::text)
 ORDER BY `+key+`,tenant_id,challenge_id LIMIT $5),
gone AS (DELETE FROM `+quoted+`.challenges c USING page WHERE page.decoy AND c.decoy
 AND (c.tenant_id,c.challenge_id)=(page.tenant_id,page.challenge_id)
 AND c.expires_at < pg_catalog.clock_timestamp() - `+decoyGraceSQL+` RETURNING 1),
last AS (SELECT position_at,tenant_id,challenge_id FROM page ORDER BY position_at DESC,tenant_id DESC,challenge_id DESC LIMIT 1),
moved AS (UPDATE `+quoted+`.otp_decoy_purge_cursors u SET position_at=last.position_at,tenant_id=last.tenant_id,challenge_id=last.challenge_id
 FROM last WHERE u.branch=$1)
SELECT count(*) FROM gone`, branch, cursor, tenant, challenge, limit).Scan(&deleted); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return deleted, nil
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
	// The suppressed command records no recipient, so its binding carries the
	// record-free suppressed schema. The decoy row is the challenge a real send
	// of that same command would write: issuance schema, challenge as record.
	subject := identity.FeatureSubjectUser
	if binding.UserID == "" {
		subject = identity.FeatureSubjectAnonymousFlow
	}
	issued := binding
	issued.SchemaID, issued.SchemaVersion, issued.RecordID = issuanceOperation(subject).SchemaID, issuanceOperation(subject).SchemaVersion, continuation.Scope.ChallengeID
	return p.issueDecoyChallenge(ctx, w, request.continuation, request.policy, request.expiresAt, issued, recheck)
}

// issueDecoyChallenge writes the decoy for any suppressed send: continuation
// and policy are the ones a real send would use, ceiling caps the expiry as
// the original flow caps a real challenge's, and issued is the binding the
// real send's challenge row would carry.
func (p *Contributor) issueDecoyChallenge(ctx context.Context, w kernel.Work, original otp.Continuation, policy otp.AttemptPolicy, ceiling time.Time, issued identity.CommandBinding, recheck func() error) error {
	if recheck == nil {
		return ErrInvalidCommand
	}
	continuation, err := original.Bindings()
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
	profile, _, err := policy.Bindings()
	if err != nil {
		return ErrInvalidCommand
	}
	expires := now.Add(profile.TTL)
	if ceiling.Before(expires) {
		expires = ceiling
	}
	draft, err := otp.NewDecoyChallenge(ctx, p.codec.verifier, original, policy, now, expires)
	if err != nil {
		return ErrInvalidCommand
	}
	if err := p.lockout.persistIssuance(ctx, query, w.Exec, p.codec, family, draft, issued, now, true); err != nil {
		return err
	}
	// Predecessor locking inside persistIssuance can wait as a real issuance's
	// does; a flow refused after that wait rolls the decoy back with it.
	return recheck()
}
