package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// PhoneOTPMFARecordMigrationSource adds only phone SMS-code primary plus TOTP
// session schemas 33/34 to an explicitly selected installed record constraint
// pair. Allocate Version..Version+2 permanently and upgrade readers first.
// Expansion keeps the old checks and adds NOT VALID replacements; separate
// validation scans permit ordinary reads/writes; a brief cutover drops the old
// checks. Lock waits are bounded to two seconds. Existing rows and predecessor
// predicates are unchanged. Reverting code can leave this forward history
// installed; there is no destructive down migration or backfill.
//
// Install it last in the record-constraint chain: after the base, CSRF, OTP,
// continuation, magic-link, MFA, password-MFA, recovery and OTP-factor
// histories, and after any selected passkey-MFA, trusted-device,
// security-key or staged password-MFA record sources. PreviousConstraint names
// whichever record check is currently installed: session_record_binding_v6
// through _v9, or the passkey_mfa_v1, trusted_device_v1, security_key_mfa_v1
// or password_mfa_v1 replacement.
type PhoneOTPMFARecordMigrationSource struct {
	Schema, PreviousConstraint string
	Version                    migrations.Version
}

// Load returns three forward-only transactional migrations without IO.
// Unknown, missing or unvalidated predecessor pairs deny; cancellation is kept.
func (s PhoneOTPMFARecordMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	continuation, known := map[string]string{
		"session_record_binding_v6":                  "session_credential_continuation_v3",
		"session_record_binding_v7":                  "session_credential_continuation_v4",
		"session_record_binding_v8":                  "session_credential_continuation_v5",
		"session_record_binding_v9":                  "session_credential_continuation_v6",
		"session_record_binding_passkey_mfa_v1":      "session_credential_continuation_passkey_mfa_v1",
		"session_record_binding_trusted_device_v1":   "session_credential_continuation_trusted_device_v1",
		"session_record_binding_security_key_mfa_v1": "session_credential_continuation_security_key_mfa_v1",
		"session_record_binding_password_mfa_v1":     "session_credential_continuation_password_mfa_v1",
	}[s.PreviousConstraint]
	if ctx == nil || !validSchema(s.Schema) || !known || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "session_phone_otp_mfa_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	branch, err := phoneOTPMFARecordBranch()
	if err != nil {
		return nil, err
	}
	names := strings.NewReplacer(
		"session_record_binding_security_key_mfa_v1", "session_record_binding_phone_otp_mfa_v1",
		"session_credential_continuation_security_key_mfa_v1", "session_credential_continuation_phone_otp_mfa_v1",
		"identity.security-key-mfa.", "identity.phone-otp-mfa.",
		"$security_key_mfa_record$", "$phone_otp_mfa_record$",
		"$security_key_mfa_record_ownership$", "$phone_otp_mfa_record_ownership$",
		"security-key MFA record replacement mismatch", "phone OTP MFA record replacement mismatch",
		"(''23''::jsonb,''24''::jsonb) AND NOT record ? ''Continuation'' AND record->''MFA''->>''Method''=''security-key''", "(''33''::jsonb,''34''::jsonb) AND NOT record ? ''Continuation'' AND record->''MFA''->>''Method''=''totp''",
	)
	expand := names.Replace(securityKeyMFARecordExpandSQL)
	ownership := names.Replace(securityKeyMFARecordOwnershipSQL)
	if expand == securityKeyMFARecordExpandSQL || !strings.Contains(expand, "''33''::jsonb") || ownership == securityKeyMFARecordOwnershipSQL {
		return nil, identity.UnavailableError{}
	}
	replace := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema,
		"@previous@", s.PreviousConstraint, "@previous_continuation@", continuation, "@branch@", strings.ReplaceAll(branch, "'", "''"))
	validation := "SET LOCAL lock_timeout='2s';\nSET LOCAL search_path=pg_catalog;\nLOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;\n" +
		strings.ReplaceAll(ownership, "@require_validated@", "false") + `
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_record_binding_phone_otp_mfa_v1;
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_credential_continuation_phone_otp_mfa_v1;`
	cutover := "SET LOCAL lock_timeout='2s';\nSET LOCAL search_path=pg_catalog;\nLOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;\n" +
		strings.ReplaceAll(ownership, "@require_validated@", "true") + `
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous@;
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous_continuation@;`
	var result []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_session_phone_otp_mfa_record_expand", expand},
		{"identity_session_phone_otp_mfa_record_validate", validation},
		{"identity_session_phone_otp_mfa_record_cutover", cutover},
	} {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, replace.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// phoneOTPMFARecordBranch admits exactly the native codec's schemas 33/34: an
// OTP-kind session whose phone primary is retained under OTP and whose TOTP
// factor names that primary and stays within its admission window.
func phoneOTPMFARecordBranch() (string, error) {
	base := strings.NewReplacer("'1' AND NOT record ? 'CSRF'", "'33' AND NOT record ? 'CSRF'", "'2' AND jsonb_typeof(record->'CSRF')", "'34' AND jsonb_typeof(record->'CSRF')").Replace(csrfSchemaSQL)
	_, base, ok := strings.Cut(base, "CHECK((\n")
	if !ok {
		return "", identity.UnavailableError{}
	}
	base, ok = strings.CutSuffix(base, ") IS TRUE);\n")
	if !ok {
		return "", identity.UnavailableError{}
	}
	_, primary, ok := strings.Cut(otpSchemaSQL, " OR (record->>'Schema' IN ('3','4')\n")
	if !ok {
		return "", identity.UnavailableError{}
	}
	primary, _, ok = strings.Cut(primary, "))\n AND ((record->>'Schema' IN ('1','3')")
	if !ok || !strings.HasPrefix(primary, " AND record->'Authentication'->>'Kind'='3'\n") {
		return "", identity.UnavailableError{}
	}
	primary = strings.Replace(primary, "record->'OTP'->>'IdentifierKind' IN ('email','phone')", "record->'OTP'->>'IdentifierKind'='phone'", 1)
	factor, ok := strings.CutSuffix(mfaRecordSQL, securityKeyMFALegacyTimeSuffix)
	if !ok {
		return "", identity.UnavailableError{}
	}
	factor = strings.ReplaceAll(factor, "record->'MagicLink'->>'CommandID'", "record->'OTP'->>'CommandID'")
	if strings.Contains(factor, "MagicLink") || !strings.Contains(primary, "'phone'") {
		return "", identity.UnavailableError{}
	}
	return base + " AND NOT record ? 'MagicLink' AND NOT record ? 'Continuation'\n" + primary + "\n AND " + factor + phoneOTPMFARecordTimeSQL() + phoneOTPMFARecordShapeSQL, nil
}

func phoneOTPMFARecordTimeSQL() string {
	return strings.NewReplacer(
		"record->'Authentication'->'Proof'->>'IssuedAt'", "record->'OTP'->>'AuthenticatedAt'",
		"record->'Authentication'->'Proof'->>'ExpiresAt'", "record->'OTP'->>'ValidUntil'",
	).Replace(securityKeyMFARecordTimeSQL())
}

const phoneOTPMFARecordShapeSQL = `
 AND record ?& ARRAY['Schema','SessionID','FamilyID','TenantID','UserID','Audience','Version','FamilyVersion','Remember','Authority','Lookup','Authentication','IssuedAt','LastActivityAt','OTP','MFA']
 AND record - ARRAY['Schema','SessionID','FamilyID','TenantID','UserID','Audience','Version','FamilyVersion','Remember','Authority','Lookup','Authentication','IssuedAt','LastActivityAt','OTP','MFA','CSRF']='{}'::jsonb`
