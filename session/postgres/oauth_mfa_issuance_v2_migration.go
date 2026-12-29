package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// OAuthMFAIssuanceV2MigrationSource adds the four MFA completion issuance
// purposes (identity.mfa.totp-verify, otp-verify, recovery-use and
// security-key-assert-verify) to the sole installed session_issuances purpose
// constraint, which must already admit identity.oauth.callback, under
// session_issuances_purpose_oauth_mfa_v2. An OAuth-only graph never installs
// the native MFA issuance history, so its OAuth MFA completions would
// otherwise fail the purpose CHECK at session issue. The predecessor's
// predicate is preserved verbatim; no row or old migration is rewritten.
// Install it after every other issuance purpose expansion.
// Zero-downtime stages: expansion adds the superset NOT VALID beside the
// predecessor and records the predecessor's name on it, validation scans rows
// in its own transaction, and cutover drops exactly that recorded
// predecessor. A cutover that finds any other purpose constraint, such as one
// a later expansion installed in place of the predecessor, refuses and
// changes nothing. Each runs under a 2s lock timeout; there is no destructive
// down migration. RequireOAuthMFAIssuanceSchema refuses startup until the
// purposes are live.
type OAuthMFAIssuanceV2MigrationSource struct {
	Schema                                     string
	Version, ValidationVersion, CutoverVersion migrations.Version
}

// Load returns the three stages without IO. Invalid scope, versions, nil
// contexts and cancellation produce no work.
func (s OAuthMFAIssuanceV2MigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.CutoverVersion <= s.ValidationVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_oauth_mfa_issuance_v2_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	replace := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema)
	var result []migrations.Migration
	for _, stage := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.Version, "identity_session_oauth_mfa_issuance_v2_expand", oauthMFAIssuanceV2ExpandSQL},
		{s.ValidationVersion, "identity_session_oauth_mfa_issuance_v2_validate", oauthMFAIssuanceV2ValidateSQL},
		{s.CutoverVersion, "identity_session_oauth_mfa_issuance_v2_cutover", oauthMFAIssuanceV2CutoverSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, migrations.TransactionModeDefault, replace.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// Count every purpose constraint first: a second, invalid or unvalidated one
// must not hide. The exclusive lock keeps the predecessor stable between
// reading it, adding the superset beside it and recording its name.
const oauthMFAIssuanceV2ExpandSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE @schema@.session_issuances IN ACCESS EXCLUSIVE MODE;
DO $identity_oauth_mfa_issuance_v2$
DECLARE purpose_count bigint; prior text; predicate text;
BEGIN
 SELECT count(*), min(c.conname::text) INTO purpose_count, prior FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.session_issuances'::pg_catalog.regclass AND c.contype='c' AND c.conname LIKE 'session\_issuances\_purpose%';
 IF purpose_count<>1 OR prior='session_issuances_purpose_oauth_mfa_v2' THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session oauth MFA issuance predecessor missing, ambiguous or already expanded';
 END IF;
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO predicate FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='purpose' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.session_issuances'::pg_catalog.regclass AND c.conname=prior AND c.contype='c' AND c.convalidated AND a.attnum=ANY(c.conkey);
 IF predicate IS NULL OR pg_catalog.strpos(predicate,'identity.oauth.callback')=0 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session oauth MFA issuance requires the OAuth signin issuance history';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.session_issuances ADD CONSTRAINT session_issuances_purpose_oauth_mfa_v2 CHECK ((%s) OR purpose IN (%L,%L,%L,%L)) NOT VALID','@schema_name@',predicate,
  'identity.mfa.totp-verify','identity.mfa.otp-verify','identity.mfa.recovery-use','identity.mfa.security-key-assert-verify');
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT session_issuances_purpose_oauth_mfa_v2 ON %I.session_issuances IS %L','@schema_name@','identity.oauth-mfa-issuance.v2:' || prior);
END
$identity_oauth_mfa_issuance_v2$;
`

// SHARE UPDATE EXCLUSIVE keeps the superset stable during the scan without
// blocking ordinary reads and writes.
const oauthMFAIssuanceV2ValidateSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE @schema@.session_issuances IN SHARE UPDATE EXCLUSIVE MODE;
ALTER TABLE @schema@.session_issuances VALIDATE CONSTRAINT session_issuances_purpose_oauth_mfa_v2;
`

// Cutover drops only the predecessor the expansion recorded, once the
// validated superset stands beside it; anything else is refused unchanged.
const oauthMFAIssuanceV2CutoverSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE @schema@.session_issuances IN ACCESS EXCLUSIVE MODE;
DO $identity_oauth_mfa_issuance_v2_cutover$
DECLARE purpose_count bigint; prior text; superset boolean; recorded text;
BEGIN
 SELECT count(*), min(c.conname::text) INTO purpose_count, prior FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.session_issuances'::pg_catalog.regclass AND c.contype='c' AND c.conname LIKE 'session\_issuances\_purpose%' AND c.conname<>'session_issuances_purpose_oauth_mfa_v2';
 SELECT bool_and(c.convalidated), min(pg_catalog.obj_description(c.oid,'pg_constraint')) INTO superset, recorded FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.session_issuances'::pg_catalog.regclass AND c.contype='c' AND c.conname='session_issuances_purpose_oauth_mfa_v2';
 IF purpose_count<>1 OR superset IS NOT TRUE OR recorded IS DISTINCT FROM 'identity.oauth-mfa-issuance.v2:' || prior THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session oauth MFA issuance cutover requires the validated superset and its recorded predecessor';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.session_issuances DROP CONSTRAINT %I','@schema_name@',prior);
END
$identity_oauth_mfa_issuance_v2_cutover$;
`
