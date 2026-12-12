package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// TrustedDeviceRevokeFactorMigrationSource optionally admits exact native TOTP
// proof use for trusted-device revocation. Base must contain the selected native
// factor-verification history, including email-change proof use. Version,
// ValidationVersion and CutoverVersion follow that history in the same permanent
// namespace. Install all three steps before selecting the revocation consumer.
//
// Expansion retains the installed CHECK and adds its wider replacement NOT VALID
// under a bounded metadata lock. Separate validation scans without retaining that
// exclusive lock; cutover then removes only the old CHECK and preserves its name.
// All previous purposes, command foreign keys, original evidence and atomic use
// markers remain unchanged. OTP proofs and generic mutation authority are not
// enabled. The caller's bounded migration runner owns execution and transaction
// lifetimes. No records are backfilled and no destructive downgrade is supplied;
// reverting runtime code can retain this additive schema.
type TrustedDeviceRevokeFactorMigrationSource struct {
	Base                                       migrations.Source
	Version, ValidationVersion, CutoverVersion migrations.Version
}

// Load is pure, forward-only and preserves the exact installed prefix. Invalid
// source, context or version ordering returns no partial history. Existing
// unmanaged same-name constraints fail at application rather than being adopted.
func (s TrustedDeviceRevokeFactorMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.CutoverVersion <= s.ValidationVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (TOTPFactorMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	expansion, err := migrations.NewMigration(s.Version, "identity_mfa_trusted_device_revoke_factor_expand", migrations.TransactionModeDefault, trustedDeviceRevokeFactorExpansionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_trusted_device_revoke_factor_validate", migrations.TransactionModeDefault, trustedDeviceRevokeFactorValidationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	cutover, err := migrations.NewMigration(s.CutoverVersion, "identity_mfa_trusted_device_revoke_factor_cutover", migrations.TransactionModeDefault, trustedDeviceRevokeFactorCutoverSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	history[len(history)-1] = expansion
	return append(history, validation, cutover), nil
}

// EmailChangeFactorMigrationSource is the latest existing proof-purpose CHECK.
// Retaining it through validation prevents premature use of the new purpose;
// the unchanged all-or-none marker and command FK still bind proof consumption.
const trustedDeviceRevokeFactorExpansionSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.factor_verifications
 ADD CONSTRAINT factor_verifications_device_revoke_purpose_v1
 CHECK(used_purpose IN('identity.mfa.recovery-regenerate','identity.mfa.factor-update','identity.mfa.disable','identity.email.change-request','identity.mfa.trusted-device-revoke')) NOT VALID;
`

const trustedDeviceRevokeFactorValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.factor_verifications VALIDATE CONSTRAINT factor_verifications_device_revoke_purpose_v1;
`

const trustedDeviceRevokeFactorCutoverSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity_mfa.factor_verifications DROP CONSTRAINT factor_verifications_used_purpose_check;
ALTER TABLE identity_mfa.factor_verifications RENAME CONSTRAINT factor_verifications_device_revoke_purpose_v1 TO factor_verifications_used_purpose_check;
`
