package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// TrustedDeviceCompletionMigrationSource extends the explicitly selected native
// issuance-purpose check after MFA issuance history. Allocate Version through
// Version+2 permanently. It retains the whole previous predicate, adds a NOT
// VALID replacement, validates separately, then drops the old CHECK under a
// two-second lock bound. Readers and TrustedDeviceRecordMigrationSource must be
// installed before selecting runtime reuse. No rows or evidence are rewritten;
// reverting code retains the forward schema, with no destructive downgrade.
type TrustedDeviceCompletionMigrationSource struct {
	Schema, PreviousConstraint string
	Version                    migrations.Version
}

// Load validates identifiers and returns three forward-only stages without IO.
func (s TrustedDeviceCompletionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || !trustedDeviceIssuancePredecessor(s.PreviousConstraint) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "session_trusted_device_completion_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	replace := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@previous@", s.PreviousConstraint)
	var result []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_session_trusted_device_completion_expand", trustedDeviceCompletionExpandSQL},
		{"identity_session_trusted_device_completion_validate", trustedDeviceCompletionValidateSQL},
		{"identity_session_trusted_device_completion_cutover", trustedDeviceCompletionCutoverSQL},
	} {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, replace.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

func trustedDeviceIssuancePredecessor(name string) bool {
	switch name {
	case "session_issuances_purpose_v6", "session_issuances_purpose_v7", "session_issuances_purpose_v8",
		"session_issuances_purpose_username_v1", "session_issuances_purpose_phone_otp_v1", "session_issuances_purpose_phone_password_v1",
		"session_issuances_purpose_anonymous_v1", "session_issuances_purpose_anonymous_upgrade_v1",
		"session_issuances_purpose_passkey_v1", "session_issuances_purpose_passkey_signup_v1", "session_issuances_purpose_oauth_v1",
		"session_issuances_purpose_onetap_v1", "session_issuances_purpose_sso_oidc_v1", "session_issuances_purpose_sso_oauth2_v1",
		"session_issuances_purpose_sso_saml_v1", "session_issuances_purpose_sso_saml_idp_v1":
		return true
	}
	return false
}

const trustedDeviceCompletionExpandSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE @schema@.session_issuances IN ACCESS EXCLUSIVE MODE;
DO $device_use$
DECLARE prior text;
BEGIN
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO STRICT prior
 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='purpose' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.session_issuances'::pg_catalog.regclass AND c.conname='@previous@'
 AND c.contype='c' AND c.convalidated AND a.attnum=ANY(c.conkey);
 IF pg_catalog.strpos(prior,'identity.mfa.totp-verify')=0 THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='trusted device completion requires native MFA issuance history';
 END IF;
 EXECUTE 'ALTER TABLE @schema@.session_issuances ADD CONSTRAINT session_issuances_purpose_device_use_v1 CHECK((' || prior || ') OR purpose=''identity.mfa.trusted-device-use'') NOT VALID';
END
$device_use$;`

const trustedDeviceCompletionValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.session_issuances VALIDATE CONSTRAINT session_issuances_purpose_device_use_v1;`

const trustedDeviceCompletionCutoverSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE @schema@.session_issuances DROP CONSTRAINT @previous@;`
