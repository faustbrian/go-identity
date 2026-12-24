package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const (
	oauthMFARecordConstraint       = "session_record_binding_oauth_mfa_v1"
	oauthMFAContinuationConstraint = "session_credential_continuation_oauth_mfa_v1"
)

// OAuthMFAMigrationSource adds the completed identity/oauth-primary MFA
// session records (OAuthMFAPrimaryPurpose with a totp, recovery-code, otp or
// security-key factor; schemas 11/12, 15/16, 19/20 and 23/24) to the sole
// installed session record and credential-continuation constraints, whichever
// earlier expansions produced them. Their predicates are preserved verbatim
// and extended under new names; no row or old migration is rewritten.
// Install it after every other session record expansion: the older fixed
// expansions then fail on the renamed constraint, and the later predicate
// expansions do not list it, so none can silently drop the OAuth branch.
// RequireOAuthMFASessionSchema refuses startup when the branch is missing.
// Expansion adds the replacements NOT VALID and drops the predecessors under
// a 2s lock timeout (the replacements are supersets); validation scans rows in
// its own transaction. There is no destructive down migration.
type OAuthMFAMigrationSource struct {
	Schema                     string
	Version, ValidationVersion migrations.Version
}

// Load returns the expansion and validation without IO. Invalid scope,
// versions, nil contexts and cancellation produce no work.
func (s OAuthMFAMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_oauth_mfa_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	branch, err := oauthMFARecordBranch()
	if err != nil {
		return nil, err
	}
	continuation := `record->>'Schema' IN ('11','12','15','16','19','20','23','24') AND NOT record ? 'Continuation' AND record->'Authentication'->'Proof'->>'Method'='oauth'`
	replace := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema,
		"@branch@", strings.ReplaceAll(branch, "'", "''"), "@continuation@", strings.ReplaceAll(continuation, "'", "''"))
	var result []migrations.Migration
	for _, stage := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.Version, "identity_session_oauth_mfa_expand", oauthMFAExpandSQL},
		{s.ValidationVersion, "identity_session_oauth_mfa_validate", oauthMFAValidateSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, migrations.TransactionModeDefault, replace.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// oauthMFARecordBranch is the closed OAuth-primary branch for all four factor
// shapes. Only owned constants and fixed substitutions enter the DDL.
func oauthMFARecordBranch() (string, error) {
	verified := func(single, csrf string) (string, error) {
		base := strings.NewReplacer("'1' AND NOT record ? 'CSRF'", "'"+single+"' AND NOT record ? 'CSRF'", "'2' AND jsonb_typeof(record->'CSRF')", "'"+csrf+"' AND jsonb_typeof(record->'CSRF')").Replace(csrfSchemaSQL)
		_, base, ok := strings.Cut(base, "CHECK((\n")
		if !ok {
			return "", identity.UnavailableError{}
		}
		base, ok = strings.CutSuffix(base, ") IS TRUE);\n")
		if !ok {
			return "", identity.UnavailableError{}
		}
		return base, nil
	}
	proof := strings.NewReplacer(
		"record->'MagicLink'->>'CommandID'", "record->'Authentication'->'Proof'->>'ID'",
		"record->'MagicLink'->>'AuthenticatedAt'", "record->'Authentication'->'Proof'->>'IssuedAt'",
		"record->'MagicLink'->>'ValidUntil'", "record->'Authentication'->'Proof'->>'ExpiresAt'",
	)
	// The OAuth primary: a single-factor provider signin held non-final for
	// its factor, never a password comparison or a passkey assertion.
	primary := strings.NewReplacer("'Method'='password'", "'Method'='oauth'", string(session.PasswordMFAPrimaryPurpose), string(session.OAuthMFAPrimaryPurpose)).Replace(passwordMFAPrimarySQL)
	if !strings.Contains(primary, "'Method'='oauth'") || !strings.Contains(primary, string(session.OAuthMFAPrimaryPurpose)) {
		return "", identity.UnavailableError{}
	}
	recovery := strings.NewReplacer(
		"'Remember','VerifiedAt','ValidUntil']", "'Remember','VerifiedAt','ValidUntil','RecoverySetID','RecoverySetVersion']",
		"record->'MFA'->>'Method'='totp'", "record->'MFA'->>'Method'='recovery-code'",
	).Replace(mfaRecordSQL) + recoverySetRecordSQL
	otp := strings.ReplaceAll(mfaRecordSQL, "record->'MFA'->>'Method'='totp'", "record->'MFA'->>'Method'='otp'")
	securityKey, ok := strings.CutSuffix(mfaRecordSQL, securityKeyMFALegacyTimeSuffix)
	if !ok {
		return "", identity.UnavailableError{}
	}
	securityKey = strings.ReplaceAll(securityKey, "record->'MFA'->>'Method'='totp'", "record->'MFA'->>'Method'='security-key'")
	var branches []string
	for _, shape := range []struct{ single, csrf, factor, suffix string }{
		{"11", "12", mfaRecordSQL, ""},
		{"15", "16", recovery, ""},
		{"19", "20", otp, ""},
		{"23", "24", securityKey, securityKeyMFARecordTimeSQL() + securityKeyMFARecordShapeSQL},
	} {
		base, err := verified(shape.single, shape.csrf)
		if err != nil {
			return "", err
		}
		branches = append(branches, "("+base+" AND "+primary+" AND "+proof.Replace(shape.factor)+shape.suffix+")")
	}
	return strings.Join(branches, " OR "), nil
}

// Count every candidate name first: a second, invalid or unvalidated guard
// must not hide behind the shape filter. The exclusive lock keeps both
// predecessors stable between reading and replacing them.
const oauthMFAExpandSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;
DO $identity_oauth_mfa$
DECLARE record_count bigint; continuation_count bigint; prior_record text; prior_continuation text; record_predicate text; continuation_predicate text;
BEGIN
 SELECT count(*), min(c.conname::text) INTO record_count, prior_record FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.contype='c' AND c.conname LIKE 'session\_record\_binding%';
 SELECT count(*), min(c.conname::text) INTO continuation_count, prior_continuation FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.contype='c' AND c.conname LIKE 'session\_credential\_continuation%';
 IF record_count<>1 OR continuation_count<>1 OR prior_record='session_record_binding_oauth_mfa_v1' OR prior_continuation='session_credential_continuation_oauth_mfa_v1' THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session oauth MFA predecessor constraints missing, ambiguous or already expanded';
 END IF;
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO record_predicate FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname=prior_record AND c.contype='c' AND c.convalidated AND a.attnum=ANY(c.conkey);
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO continuation_predicate FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname=prior_continuation AND c.contype='c' AND c.convalidated AND a.attnum=ANY(c.conkey);
 IF record_predicate IS NULL OR continuation_predicate IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session oauth MFA predecessor constraint mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT session_record_binding_oauth_mfa_v1 CHECK (((%s) OR (@branch@)) IS TRUE) NOT VALID','@schema_name@',record_predicate);
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT session_credential_continuation_oauth_mfa_v1 CHECK (((%s) OR (@continuation@)) IS TRUE) NOT VALID','@schema_name@',continuation_predicate);
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions DROP CONSTRAINT %I, DROP CONSTRAINT %I','@schema_name@',prior_record,prior_continuation);
END
$identity_oauth_mfa$;
`

// SHARE UPDATE EXCLUSIVE keeps the replacements stable during the scan
// without blocking ordinary reads and writes.
const oauthMFAValidateSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_record_binding_oauth_mfa_v1;
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_credential_continuation_oauth_mfa_v1;
`

// RequireOAuthMFASessionSchema is the startup readiness check for OAuth MFA
// sessions: the OAuth-primary record and continuation constraints, or the
// clock-lead pair (with its guard) that MFAClockLeadMigrationSource derived
// from them, must be
// the installed, validated ones. Anything else is schema-incompatible
// (ForbiddenError). When the clock lead took effect but its checks lost the
// clock-lead names, as after OAuthMFAMigrationSource ran again, the
// ForbiddenError is joined with ErrMFAClockLeadReplaced. A failed read is
// UnavailableError. It reads catalog
// metadata only, through the borrowed pool within the caller's deadline.
func RequireOAuthMFASessionSchema(ctx context.Context, pool *database.Pool, schema string) error {
	if ctx == nil || pool == nil || !validSchema(schema) {
		return identity.InvalidInputError{Field: "session_oauth_mfa_schema"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	var ready bool
	// MFAClockLeadMigrationSource replaces the pair with the clock-lead pair,
	// which keeps the OAuth branch; its marker names the OAuth MFA check.
	// The clock lead also installs a validated guard check, which is not part
	// of the pair.
	err := pool.Raw().QueryRow(bounded, `SELECT (count(*) FILTER (WHERE c.conname IN ($2,$3) AND c.convalidated)=2
  OR count(*) FILTER (WHERE c.conname IN ($4,$5) AND c.convalidated)=2
  AND bool_or(c.conname=$6 AND c.convalidated)
  AND bool_or(c.conname=$4 AND pg_catalog.obj_description(c.oid,'pg_constraint') LIKE 'identity.mfa-clock-lead.v1:' || $2 || ':%'))
 AND count(*) FILTER (WHERE (c.conname LIKE 'session\_record\_binding%' OR c.conname LIKE 'session\_credential\_continuation%') AND c.conname<>$6)=2
 FROM pg_catalog.pg_constraint c WHERE c.conrelid=($1||'.sessions')::pg_catalog.regclass AND c.contype='c'`, pgx.Identifier{schema}.Sanitize(), oauthMFARecordConstraint, oauthMFAContinuationConstraint, mfaClockLeadConstraint, mfaClockLeadContinuationConstraint, mfaClockLeadGuardConstraint).Scan(&ready)
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return cause
		}
		return identity.UnavailableError{}
	}
	if err := mfaClockLeadIntact(ctx, bounded, pool, schema); err != nil {
		return err
	}
	if !ready {
		return identity.ForbiddenError{}
	}
	return nil
}

// mfaClockLeadIntact refuses a schema where MFAClockLeadMigrationSource is
// only partly applied (ErrMFAClockLeadIncomplete) or its checks were replaced
// (ErrMFAClockLeadReplaced), each joined with identity.ForbiddenError. A
// failed read is UnavailableError, or the caller's context error.
func mfaClockLeadIntact(ctx, bounded context.Context, pool *database.Pool, schema string) error {
	incomplete, err := mfaClockLeadIncomplete(bounded, pool, schema)
	if err == nil && incomplete {
		return errors.Join(identity.ForbiddenError{}, ErrMFAClockLeadIncomplete)
	}
	var reverted bool
	if err == nil {
		reverted, err = mfaClockLeadReverted(bounded, pool, schema)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return identity.UnavailableError{}
	}
	if reverted {
		return errors.Join(identity.ForbiddenError{}, ErrMFAClockLeadReplaced)
	}
	return nil
}

// ErrMFAClockLeadIncomplete reports a session schema where
// MFAClockLeadMigrationSource added its record check but has not finished:
// the predecessor continuation check named in its marker is still installed
// and the clock-lead continuation is not. Run the remaining stages; each is
// safe to rerun.
var ErrMFAClockLeadIncomplete = errors.New("session/postgres: MFA clock-lead migration incomplete; rerun MFAClockLeadMigrationSource to finish its validate and cutover stages")

// mfaClockLeadIncomplete reports whether the clock-lead record check exists
// while the predecessor continuation named in its marker is still installed
// and the clock-lead continuation is not.
func mfaClockLeadIncomplete(ctx context.Context, pool *database.Pool, schema string) (bool, error) {
	rows, err := pool.Raw().Query(ctx, `SELECT c.conname::text, coalesce(pg_catalog.obj_description(c.oid,'pg_constraint'),'') FROM pg_catalog.pg_constraint c
 WHERE c.conrelid=($1||'.sessions')::pg_catalog.regclass AND c.contype='c' AND (c.conname LIKE 'session\_record\_binding%' OR c.conname LIKE 'session\_credential\_continuation%')`, pgx.Identifier{schema}.Sanitize())
	if err != nil {
		return false, err
	}
	defer rows.Close()
	comments := map[string]string{}
	for rows.Next() {
		var name, comment string
		if err := rows.Scan(&name, &comment); err != nil {
			return false, err
		}
		comments[name] = comment
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return mfaClockLeadIncompleteIn(comments), nil
}

// mfaClockLeadIncompleteIn is mfaClockLeadIncomplete over installed check
// names and their comments.
func mfaClockLeadIncompleteIn(comments map[string]string) bool {
	marker, lead := comments[mfaClockLeadConstraint]
	if _, done := comments[mfaClockLeadContinuationConstraint]; !lead || done {
		return false
	}
	fields := strings.Split(marker, ":")
	if len(fields) != 5 || fields[0] != "identity.mfa-clock-lead.v1" {
		return false
	}
	_, predecessor := comments[fields[2]]
	return predecessor
}

// ErrMFAClockLeadReplaced reports a session schema where
// MFAClockLeadMigrationSource took effect but its record and continuation
// checks no longer carry the clock-lead names, for example because
// OAuthMFAMigrationSource ran again after it. No supported history reaches
// this state; restore the clock-lead pair before serving sessions.
var ErrMFAClockLeadReplaced = errors.New("session/postgres: MFA clock-lead record checks were replaced; OAuthMFAMigrationSource must not run after MFAClockLeadMigrationSource")

// mfaClockLeadReverted reports whether the clock lead's relaxed clauses are
// installed under any name other than the clock-lead pair, or the clock-lead
// record check lost its continuation partner. The relaxed clauses are the
// durable evidence that MFAClockLeadMigrationSource was applied.
func mfaClockLeadReverted(ctx context.Context, pool *database.Pool, schema string) (bool, error) {
	rows, err := pool.Raw().Query(ctx, `SELECT c.conname::text, pg_catalog.pg_get_expr(c.conbin,c.conrelid) FROM pg_catalog.pg_constraint c
 WHERE c.conrelid=($1||'.sessions')::pg_catalog.regclass AND c.contype='c' AND (c.conname LIKE 'session\_record\_binding%' OR c.conname LIKE 'session\_credential\_continuation%')`, pgx.Identifier{schema}.Sanitize())
	if err != nil {
		return false, err
	}
	defer rows.Close()
	names := map[string]string{}
	for rows.Next() {
		var name, predicate string
		if err := rows.Scan(&name, &predicate); err != nil {
			return false, err
		}
		names[name] = predicate
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return mfaClockLeadRevertedIn(names), nil
}

// mfaClockLeadRevertedIn is mfaClockLeadReverted over installed check names
// and predicates.
func mfaClockLeadRevertedIn(checks map[string]string) bool {
	_, lead := checks[mfaClockLeadConstraint]
	_, continuation := checks[mfaClockLeadContinuationConstraint]
	if lead != continuation {
		return true
	}
	for name, predicate := range checks {
		if name == mfaClockLeadConstraint {
			continue
		}
		for _, clause := range mfaClockLeadClauses(identity.MaximumStampLead) {
			if strings.Contains(predicate, clause[1]) {
				return true
			}
		}
	}
	return false
}
