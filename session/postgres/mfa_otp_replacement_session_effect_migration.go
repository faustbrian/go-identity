package postgres

import (
	"context"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// MFAOTPReplacementSessionMigrationSource appends only the exact OTP
// confirmation disposition purpose. Existing regeneration/update/disable/TOTP
// histories and retained disposition bytes remain unchanged. Allocate Version
// and ValidationVersion permanently after the selected disposition prefix.
// Install both before selecting this effect. There is no data rewrite/backfill;
// reverting code leaves this additive purpose and retained evidence in place.
type MFAOTPReplacementSessionMigrationSource struct {
	Schema                     string
	Version, ValidationVersion migrations.Version
}

// Load returns a metadata-only NOT VALID extension and separately transactional
// validation without IO. The adding lock is not held through the validation
// scan; validation permits concurrent reads/writes. Both fail after at most five
// seconds waiting for a lock. Existing disposition history must already exist.
func (s MFAOTPReplacementSessionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if _, err := (MFARecoverySessionMigrationSource{Schema: s.Schema, Version: s.Version}).Load(ctx); err != nil {
		return nil, err
	}
	if _, err := (MFARecoverySessionMigrationSource{Schema: s.Schema, Version: s.ValidationVersion}).Load(ctx); err != nil {
		return nil, err
	}
	if s.ValidationVersion <= s.Version {
		return nil, identity.InvalidInputError{Field: "session_mfa_otp_replacement_migration"}
	}
	step, err := migrations.NewMigration(s.Version, "identity_mfa_otp_replacement_session_effects", migrations.TransactionModeDefault, strings.ReplaceAll(otpReplacementSessionSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize()), "")
	if err != nil {
		return nil, err
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_otp_replacement_session_effects_validate", migrations.TransactionModeDefault, strings.ReplaceAll(otpReplacementSessionValidationSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize()), "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{step, validation}, nil
}

const otpReplacementSessionSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE @schema@.mfa_recovery_dispositions
 DROP CONSTRAINT mfa_recovery_dispositions_purpose_check,
 ADD CONSTRAINT mfa_recovery_dispositions_purpose_check
 CHECK(purpose IN('identity.mfa.recovery-regenerate','identity.mfa.factor-update','identity.mfa.disable','identity.mfa.totp-verify','identity.mfa.otp-verify')) NOT VALID;`

const otpReplacementSessionValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE @schema@.mfa_recovery_dispositions VALIDATE CONSTRAINT mfa_recovery_dispositions_purpose_check;`
