package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OTPOrganizationActionFactorMigrationSource optionally admits exact native
// OTP proof use for the organization owner actions (archive, restore, delete
// and owner transfer). Base must contain the OTP proof history through
// OTPRecoveryRegenerationMigrationSource's validation. Version,
// ValidationVersion and CutoverVersion follow that history in the same
// permanent namespace. Install all three steps before selecting an
// organization action OTP factor consumer.
//
// Expansion retains the installed CHECK and adds its wider replacement NOT
// VALID under a bounded metadata lock; validation scans without that
// exclusive lock; cutover removes only the old CHECK and preserves its name.
// No records are backfilled and no destructive downgrade is supplied;
// reverting runtime code can retain this schema.
type OTPOrganizationActionFactorMigrationSource struct {
	Base                                       migrations.Source
	Version, ValidationVersion, CutoverVersion migrations.Version
}

// Load is pure, forward-only and preserves the exact installed prefix. A
// history without the OTP recovery-regeneration purposes, an invalid context
// or a bad version order returns no partial history.
func (s OTPOrganizationActionFactorMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.CutoverVersion <= s.ValidationVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (TOTPFactorMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	history = history[:len(history)-1]
	var expanded, validated bool
	for _, old := range history {
		switch {
		case old.Name() == "identity_mfa_otp_recovery_regeneration_expand" && old.UpSQL() == otpRecoveryRegenerationExpandSQL:
			expanded = true
		case old.Name() == "identity_mfa_otp_recovery_regeneration_validate" && old.UpSQL() == otpRecoveryRegenerationValidateSQL:
			validated = expanded
		}
	}
	if !validated {
		return nil, invalidAuthority()
	}
	for _, stage := range []struct {
		version   migrations.Version
		name, sql string
	}{
		{s.Version, "identity_mfa_otp_organization_action_factor_expand", otpOrganizationActionFactorExpansionSQL},
		{s.ValidationVersion, "identity_mfa_otp_organization_action_factor_validate", otpOrganizationActionFactorValidationSQL},
		{s.CutoverVersion, "identity_mfa_otp_organization_action_factor_cutover", otpOrganizationActionFactorCutoverSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, migrations.TransactionModeDefault, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, step)
	}
	return history, nil
}

// The recovery-regeneration CHECK is the latest OTP proof-purpose CHECK;
// retaining it through validation prevents premature use of the new purposes.
const otpOrganizationActionFactorExpansionSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.otp_factor_verifications
 ADD CONSTRAINT otp_factor_verifications_organization_action_purpose_v1
 CHECK(used_purpose IN('identity.mfa.factor-update','identity.mfa.disable','identity.mfa.recovery-regenerate','identity.organization.archive','identity.organization.restore','identity.organization.delete','identity.organization.owner-transfer')) NOT VALID;
`

const otpOrganizationActionFactorValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.otp_factor_verifications VALIDATE CONSTRAINT otp_factor_verifications_organization_action_purpose_v1;
`

const otpOrganizationActionFactorCutoverSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.otp_factor_verifications DROP CONSTRAINT otp_factor_verifications_used_purpose_check;
ALTER TABLE identity_mfa.otp_factor_verifications RENAME CONSTRAINT otp_factor_verifications_organization_action_purpose_v1 TO otp_factor_verifications_used_purpose_check;
`
