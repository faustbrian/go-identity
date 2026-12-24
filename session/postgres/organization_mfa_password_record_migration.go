package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// OrganizationMFAPasswordRecordMigrationSource admits password/TOTP bearer
// session records (schema 11, no CSRF) that carry a selected organization,
// added to an explicitly named installed record constraint pair. Allocate
// Version..Version+2 permanently and upgrade readers first. Expansion keeps
// the old checks and adds NOT VALID replacements; a separate validation scan
// permits ordinary reads and writes; a brief cutover drops the old checks.
// Lock waits are bounded to two seconds. Existing rows and predecessor
// predicates are unchanged, and there is no destructive down migration.
//
// Install it last in the record-constraint chain, after the password-MFA
// history and any passkey-MFA, trusted-device, security-key or phone OTP
// record sources. PreviousConstraint names whichever record check is installed:
// session_record_binding_v7 through _v9, or the passkey_mfa_v1,
// trusted_device_v1, password_mfa_v1, security_key_mfa_v1 or phone_otp_mfa_v1
// replacement. OTP, recovery-code, cookie and trusted-device
// password sessions still refuse a selected organization.
type OrganizationMFAPasswordRecordMigrationSource struct {
	Schema, PreviousConstraint string
	Version                    migrations.Version
}

// Load returns three forward-only transactional migrations without IO.
// Unknown, missing or unvalidated predecessor pairs deny; cancellation is kept.
func (s OrganizationMFAPasswordRecordMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	continuation, known := map[string]string{
		"session_record_binding_v7":                  "session_credential_continuation_v4",
		"session_record_binding_v8":                  "session_credential_continuation_v5",
		"session_record_binding_v9":                  "session_credential_continuation_v6",
		"session_record_binding_passkey_mfa_v1":      "session_credential_continuation_passkey_mfa_v1",
		"session_record_binding_trusted_device_v1":   "session_credential_continuation_trusted_device_v1",
		"session_record_binding_password_mfa_v1":     "session_credential_continuation_password_mfa_v1",
		"session_record_binding_security_key_mfa_v1": "session_credential_continuation_security_key_mfa_v1",
		"session_record_binding_phone_otp_mfa_v1":    "session_credential_continuation_phone_otp_mfa_v1",
	}[s.PreviousConstraint]
	if ctx == nil || !validSchema(s.Schema) || !known || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "session_organization_mfa_password_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	branch, err := organizationMFAPasswordRecordBranch()
	if err != nil {
		return nil, err
	}
	names := strings.NewReplacer(
		"session_record_binding_security_key_mfa_v1", "session_record_binding_organization_mfa_password_v1",
		"session_credential_continuation_security_key_mfa_v1", "session_credential_continuation_organization_mfa_password_v1",
		"identity.security-key-mfa.", "identity.organization-mfa-password.",
		"$security_key_mfa_record$", "$organization_mfa_password_record$",
		"$security_key_mfa_record_ownership$", "$organization_mfa_password_record_ownership$",
		"security-key MFA record replacement mismatch", "organization MFA password record replacement mismatch",
		"(''23''::jsonb,''24''::jsonb) AND NOT record ? ''Continuation'' AND record->''MFA''->>''Method''=''security-key''", "(''11''::jsonb) AND NOT record ? ''Continuation'' AND record->''MFA''->>''Method''=''totp''",
	)
	expand := names.Replace(securityKeyMFARecordExpandSQL)
	ownership := names.Replace(securityKeyMFARecordOwnershipSQL)
	if expand == securityKeyMFARecordExpandSQL || !strings.Contains(expand, "(''11''::jsonb) AND NOT record") || ownership == securityKeyMFARecordOwnershipSQL || strings.Contains(expand+ownership, "security_key") {
		return nil, identity.UnavailableError{}
	}
	replace := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema,
		"@previous@", s.PreviousConstraint, "@previous_continuation@", continuation, "@branch@", strings.ReplaceAll(branch, "'", "''"))
	validation := "SET LOCAL lock_timeout='2s';\nSET LOCAL search_path=pg_catalog;\nLOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;\n" +
		strings.ReplaceAll(ownership, "@require_validated@", "false") + `
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_record_binding_organization_mfa_password_v1;
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_credential_continuation_organization_mfa_password_v1;`
	cutover := "SET LOCAL lock_timeout='2s';\nSET LOCAL search_path=pg_catalog;\nLOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;\n" +
		strings.ReplaceAll(ownership, "@require_validated@", "true") + `
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous@;
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous_continuation@;`
	var result []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_session_organization_mfa_password_record_expand", expand},
		{"identity_session_organization_mfa_password_record_validate", validation},
		{"identity_session_organization_mfa_password_record_cutover", cutover},
	} {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, replace.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// organizationMFAPasswordRecordBranch is the closed password/TOTP schema 11
// branch with a present organization instead of a known-empty one.
func organizationMFAPasswordRecordBranch() (string, error) {
	branch, err := passwordMFARecordBranch()
	if err != nil {
		return "", err
	}
	const empty = "record->'Authority'->'Organization'->'Present'='false'::jsonb"
	if strings.Count(branch, empty) != 1 {
		return "", identity.UnavailableError{}
	}
	branch = strings.Replace(branch, empty, "record->'Authority'->'Organization'->'Present'='true'::jsonb", 1)
	return branch + " AND record->>'Schema'='11' AND NOT record ? 'CSRF' AND record->'MFA'->>'Method'='totp' AND NOT record ? 'TrustedDevice'", nil
}
