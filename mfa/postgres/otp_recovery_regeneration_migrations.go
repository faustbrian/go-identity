package mfapostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// OTPRecoveryRegenerationMigrationSource expands original OTP proof-use custody
// after the immutable verification/disable prefix. Allocate both versions
// permanently. The metadata expansion has a five-second lock bound; validation
// is a separate transaction. No data backfill or destructive downgrade is supplied.
// Install both steps before selecting OTP regeneration. Older code remains valid
// with the additive constraint. This source itself selects no operation.
type OTPRecoveryRegenerationMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load appends two forward-only steps without IO and rejects conflicting or
// missing predecessor history. Existing migration bytes remain unchanged.
func (s OTPRecoveryRegenerationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (TOTPFactorMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	history = history[:len(history)-1]
	var proof, disable bool
	for _, old := range history {
		if old.Name() == "identity_mfa_otp_factor_verifications" && old.UpSQL() == otpFactorVerificationSQL {
			proof = true
		}
		if old.Name() == "identity_mfa_otp_disable" && old.UpSQL() == otpDisableSQL {
			disable = true
		}
	}
	if !proof || !disable {
		return nil, invalidAuthority()
	}
	for _, stage := range []struct {
		version   migrations.Version
		name, sql string
	}{
		{s.Version, "identity_mfa_otp_recovery_regeneration_expand", otpRecoveryRegenerationExpandSQL},
		{s.ValidationVersion, "identity_mfa_otp_recovery_regeneration_validate", otpRecoveryRegenerationValidateSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, migrations.TransactionModeDefault, stage.sql, "")
		if err != nil {
			return nil, err
		}
		history = append(history, step)
	}
	return history, nil
}

const otpRecoveryRegenerationExpandSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.otp_factor_verifications
 DROP CONSTRAINT otp_factor_verifications_used_purpose_check,
 ADD CONSTRAINT otp_factor_verifications_used_purpose_check
 CHECK(used_purpose IN('identity.mfa.factor-update','identity.mfa.disable','identity.mfa.recovery-regenerate')) NOT VALID;`

const otpRecoveryRegenerationValidateSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.otp_factor_verifications
 VALIDATE CONSTRAINT otp_factor_verifications_used_purpose_check;`
