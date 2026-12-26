package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// OrganizationMFAPasswordFactorRecordMigrationSource admits password/OTP
// (schema 19) and password/security-key (schema 23) bearer session records,
// without CSRF, that carry a selected organization. It extends the record
// constraint pair that OrganizationMFAPasswordRecordMigrationSource installs,
// so install it right after that source. Allocate Version..Version+2
// permanently and upgrade readers first. Expansion keeps the old checks and
// adds NOT VALID replacements; a separate validation scan permits ordinary
// reads and writes; a brief cutover drops the old checks. Lock waits are
// bounded to two seconds. Existing rows and predecessor predicates are
// unchanged, and there is no destructive down migration.
//
// Expansion refuses unless session_record_binding_organization_mfa_password_v1
// and session_credential_continuation_organization_mfa_password_v1 are both
// installed and validated. Recovery-code, cookie and trusted-device password
// sessions still refuse a selected organization.
type OrganizationMFAPasswordFactorRecordMigrationSource struct {
	Schema  string
	Version migrations.Version
}

const (
	organizationMFAFactorPreviousRecord       = "session_record_binding_organization_mfa_password_v1"
	organizationMFAFactorPreviousContinuation = "session_credential_continuation_organization_mfa_password_v1"
	organizationMFAFactorRecord               = "session_record_binding_organization_mfa_factor_v1"
	organizationMFAFactorContinuation         = "session_credential_continuation_organization_mfa_factor_v1"
)

// Load returns three forward-only transactional migrations without IO.
// A missing or unvalidated predecessor pair denies; cancellation is kept.
func (s OrganizationMFAPasswordFactorRecordMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "session_organization_mfa_factor_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	branch, err := organizationMFAFactorRecordBranch()
	if err != nil {
		return nil, err
	}
	const continuation = "((record->''Schema''=''19''::jsonb AND record->''MFA''->>''Method''=''otp'') OR (record->''Schema''=''23''::jsonb AND record->''MFA''->>''Method''=''security-key'')) AND NOT record ? ''Continuation''"
	names := strings.NewReplacer(
		"session_record_binding_security_key_mfa_v1", organizationMFAFactorRecord,
		"session_credential_continuation_security_key_mfa_v1", organizationMFAFactorContinuation,
		"identity.security-key-mfa.", "identity.organization-mfa-factor.",
		"$security_key_mfa_record$", "$organization_mfa_factor_record$",
		"$security_key_mfa_record_ownership$", "$organization_mfa_factor_record_ownership$",
		"security-key MFA record replacement mismatch", "organization MFA factor record replacement mismatch",
		"record->''Schema'' IN (''23''::jsonb,''24''::jsonb) AND NOT record ? ''Continuation'' AND record->''MFA''->>''Method''=''security-key''", continuation,
	)
	expand := names.Replace(securityKeyMFARecordExpandSQL)
	ownership := names.Replace(securityKeyMFARecordOwnershipSQL)
	if !strings.Contains(expand, continuation) || !strings.Contains(ownership, "identity.organization-mfa-factor.continuation.v1:") || strings.Contains(expand+ownership, "security_key") || strings.Contains(expand+ownership, "security-key-mfa") {
		return nil, identity.UnavailableError{}
	}
	replace := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema,
		"@previous@", organizationMFAFactorPreviousRecord, "@previous_continuation@", organizationMFAFactorPreviousContinuation, "@branch@", strings.ReplaceAll(branch, "'", "''"))
	validation := "SET LOCAL lock_timeout='2s';\nSET LOCAL search_path=pg_catalog;\nLOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;\n" +
		strings.ReplaceAll(ownership, "@require_validated@", "false") + `
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT ` + organizationMFAFactorRecord + `;
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT ` + organizationMFAFactorContinuation + `;`
	cutover := "SET LOCAL lock_timeout='2s';\nSET LOCAL search_path=pg_catalog;\nLOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;\n" +
		strings.ReplaceAll(ownership, "@require_validated@", "true") + `
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous@;
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous_continuation@;`
	var result []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_session_organization_mfa_factor_record_expand", expand},
		{"identity_session_organization_mfa_factor_record_validate", validation},
		{"identity_session_organization_mfa_factor_record_cutover", cutover},
	} {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, replace.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// organizationMFAFactorRecordBranch is the password/OTP schema 19 branch or
// the password/security-key schema 23 branch, each with a present organization
// instead of a known-empty one, no CSRF and no trusted device.
func organizationMFAFactorRecordBranch() (string, error) {
	otp, err := organizationMFAPasswordOTPRecordBranch()
	if err != nil {
		return "", err
	}
	key, err := organizationMFAPasswordSecurityKeyRecordBranch()
	if err != nil {
		return "", err
	}
	return "(" + otp + ") OR (" + key + ")", nil
}

// organizationMFAPasswordOTPRecordBranch derives the password/OTP schema 19/20
// branch exactly as MFAOTPRecordMigrationSource stores it, then selects its
// organization-present bearer form.
func organizationMFAPasswordOTPRecordBranch() (string, error) {
	base, err := passwordMFARecordBase("19", "20")
	if err != nil {
		return "", err
	}
	factor := strings.NewReplacer(
		"record->'MagicLink'->>'CommandID'", "record->'Authentication'->'Proof'->>'ID'",
		"record->'MagicLink'->>'AuthenticatedAt'", "record->'Authentication'->'Proof'->>'IssuedAt'",
		"record->'MagicLink'->>'ValidUntil'", "record->'Authentication'->'Proof'->>'ExpiresAt'",
		"record->'MFA'->>'Method'='totp'", "record->'MFA'->>'Method'='otp'",
	).Replace(mfaRecordSQL)
	if strings.Contains(factor, "MagicLink") || !strings.Contains(factor, "record->'MFA'->>'Method'='otp'") {
		return "", identity.UnavailableError{}
	}
	return organizationPresent(base+" AND "+passwordMFAPrimarySQL+" AND "+factor, "19", "otp")
}

// organizationMFAPasswordSecurityKeyRecordBranch derives the password/
// security-key schema 23/24 branch exactly as
// SecurityKeyMFARecordMigrationSource stores it, then selects its
// organization-present bearer form.
func organizationMFAPasswordSecurityKeyRecordBranch() (string, error) {
	base, err := passwordMFARecordBase("23", "24")
	if err != nil {
		return "", err
	}
	factor, ok := strings.CutSuffix(mfaRecordSQL, securityKeyMFALegacyTimeSuffix)
	if !ok {
		return "", identity.UnavailableError{}
	}
	factor = strings.NewReplacer(
		"record->'MagicLink'->>'CommandID'", "record->'Authentication'->'Proof'->>'ID'",
		"record->'MagicLink'->>'AuthenticatedAt'", "record->'Authentication'->'Proof'->>'IssuedAt'",
		"record->'MagicLink'->>'ValidUntil'", "record->'Authentication'->'Proof'->>'ExpiresAt'",
		"record->'MFA'->>'Method'='totp'", "record->'MFA'->>'Method'='security-key'",
	).Replace(factor)
	if strings.Contains(factor, "MagicLink") || !strings.Contains(factor, "record->'MFA'->>'Method'='security-key'") {
		return "", identity.UnavailableError{}
	}
	return organizationPresent(base+" AND "+passwordMFAPrimarySQL+" AND "+factor+securityKeyMFARecordTimeSQL()+securityKeyMFARecordShapeSQL, "23", "security-key")
}

// passwordMFARecordBase is the CSRF schema base with its bearer and cookie
// schemas renamed to the given password/MFA schemas.
func passwordMFARecordBase(bearer, cookie string) (string, error) {
	base := strings.NewReplacer("'1' AND NOT record ? 'CSRF'", "'"+bearer+"' AND NOT record ? 'CSRF'", "'2' AND jsonb_typeof(record->'CSRF')", "'"+cookie+"' AND jsonb_typeof(record->'CSRF')").Replace(csrfSchemaSQL)
	if !strings.Contains(base, "'"+bearer+"' AND NOT record ? 'CSRF'") || !strings.Contains(base, "'"+cookie+"' AND jsonb_typeof(record->'CSRF')") {
		return "", identity.UnavailableError{}
	}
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

// organizationPresent replaces the single known-empty organization clause of
// branch with a present one and pins the bearer schema, method and absence of
// CSRF and trusted-device evidence.
func organizationPresent(branch, schema, method string) (string, error) {
	const empty = "record->'Authority'->'Organization'->'Present'='false'::jsonb"
	if strings.Count(branch, empty) != 1 {
		return "", identity.UnavailableError{}
	}
	branch = strings.Replace(branch, empty, "record->'Authority'->'Organization'->'Present'='true'::jsonb", 1)
	return branch + " AND record->>'Schema'='" + schema + "' AND NOT record ? 'CSRF' AND record->'MFA'->>'Method'='" + method + "' AND NOT record ? 'TrustedDevice'", nil
}
