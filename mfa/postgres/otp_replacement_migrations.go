package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OTPReplacementMigrationSource appends successor lineage after OTP management
// and removal, including an installed disable suffix. Allocate all five versions
// permanently in the listed order in the same namespace. Every step must finish
// before selecting replacement; expansion alone does not make it usable.
//
// Expansion takes bounded metadata locks and adds NOT VALID constraints. The
// separate validation step scans retained rows without keeping expansion's
// exclusive locks. Each index then builds concurrently in its own nontransactional
// migration. The caller's bounded migration runner owns execution and must honor
// TransactionModeNone. An interrupted index build may leave an invalid index:
// inspect pg_index.indisvalid and explicitly drop it concurrently before retrying;
// a same-name index is never silently adopted.
//
// Existing migration bytes, factor state and rename/removal/disable semantics
// remain unchanged. No backfill or destructive downgrade is supplied. Reverting
// code may leave the additive schema in place; this source enables no operation.
type OTPReplacementMigrationSource struct {
	Base                           migrations.Source
	Version                        migrations.Version
	ValidationVersion              migrations.Version
	PendingReplacementIndexVersion migrations.Version
	OTPPendingExpiryIndexVersion   migrations.Version
	TOTPPendingExpiryIndexVersion  migrations.Version
}

// Load appends five forward-only migrations without opening a connection.
// Missing, canceled, unordered or conflicting histories return no partial result.
func (s OTPReplacementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	previous := s.Version
	for _, next := range []migrations.Version{s.ValidationVersion, s.PendingReplacementIndexVersion, s.OTPPendingExpiryIndexVersion, s.TOTPPendingExpiryIndexVersion} {
		if next <= previous || next > migrations.Version(math.MaxInt64) {
			return nil, invalidAuthority()
		}
		previous = next
	}
	history, err := (TOTPFactorMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	previous = 0
	var management, removal, disable bool
	for _, old := range history[:len(history)-1] {
		if old.Version() <= previous {
			return nil, invalidAuthority()
		}
		previous = old.Version()
		switch old.Name() {
		case "identity_mfa_otp_factor_management":
			if management || old.UpSQL() != otpFactorManagementSQL || old.DownSQL() != "" || old.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalidAuthority()
			}
			management = true
		case "identity_mfa_otp_factor_removal":
			if !management || removal || old.UpSQL() != otpFactorRemovalSQL || old.DownSQL() != "" || old.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalidAuthority()
			}
			removal = true
		case "identity_mfa_otp_disable":
			if !removal || disable || old.UpSQL() != otpDisableSQL || old.DownSQL() != "" || old.TransactionMode() != migrations.TransactionModeDefault {
				return nil, invalidAuthority()
			}
			disable = true
		case "identity_mfa_otp_replacement", "identity_mfa_otp_replacement_expand", "identity_mfa_otp_replacement_validate", "identity_mfa_otp_replacement_unique", "identity_mfa_otp_replacement_otp_expiry", "identity_mfa_otp_replacement_totp_expiry":
			return nil, invalidAuthority()
		}
	}
	if !removal {
		return nil, invalidAuthority()
	}
	history = history[:len(history)-1]
	for _, stage := range []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.Version, "identity_mfa_otp_replacement_expand", migrations.TransactionModeDefault, otpReplacementExpansionSQL},
		{s.ValidationVersion, "identity_mfa_otp_replacement_validate", migrations.TransactionModeDefault, otpReplacementValidationSQL},
		{s.PendingReplacementIndexVersion, "identity_mfa_otp_replacement_unique", migrations.TransactionModeNone, otpReplacementUniqueIndexSQL},
		{s.OTPPendingExpiryIndexVersion, "identity_mfa_otp_replacement_otp_expiry", migrations.TransactionModeNone, otpReplacementOTPPendingExpiryIndexSQL},
		{s.TOTPPendingExpiryIndexVersion, "identity_mfa_otp_replacement_totp_expiry", migrations.TransactionModeNone, otpReplacementTOTPPendingExpiryIndexSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, stage.mode, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, step)
	}
	return history, nil
}

// The original unnamed after_authority check references two columns.
// PostgreSQL allocates otp_factor_update_effects_check1 in the retained prefix.
// identity.version is a constrained numeric domain. Adding it to a populated
// table can rewrite the heap to check existing NULLs; the equivalent NOT VALID
// range/integer CHECK keeps this nullable expansion metadata-only instead.
const otpReplacementExpansionSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.otp_factors
 DROP CONSTRAINT otp_factors_created_purpose_check,
 ADD CONSTRAINT otp_factors_created_purpose_check CHECK(created_purpose IN('identity.mfa.enable','identity.mfa.factor-update')) NOT VALID,
 ADD COLUMN replaces_factor_id text COLLATE "C",
 ADD COLUMN replaces_version numeric,
 ADD CONSTRAINT otp_replacement_binding CHECK(num_nonnulls(replaces_factor_id,replaces_version) IN(0,2) AND (replaces_factor_id IS NULL OR (created_purpose='identity.mfa.factor-update' AND replaces_factor_id<>factor_id)) AND (replaces_version IS NULL OR (replaces_version>=1 AND replaces_version<=18446744073709551615 AND scale(replaces_version)=0))) NOT VALID,
 ADD CONSTRAINT otp_replacement_predecessor FOREIGN KEY(tenant_id,user_id,replaces_factor_id) REFERENCES identity_mfa.otp_factors(tenant_id,user_id,factor_id) NOT VALID;
ALTER TABLE identity_mfa.recovery_sets DROP CONSTRAINT recovery_sets_created_purpose_check,
 ADD CONSTRAINT recovery_sets_created_purpose_check CHECK(created_purpose IN('identity.mfa.enable','identity.mfa.recovery-regenerate','identity.mfa.factor-update')) NOT VALID;
ALTER TABLE identity_mfa.otp_factor_update_effects
 DROP CONSTRAINT otp_factor_update_effects_action_check,
 DROP CONSTRAINT otp_factor_update_recovery_identity_check,
 DROP CONSTRAINT otp_factor_update_effects_check1,
 ADD COLUMN replacement_factor_id text COLLATE "C",
 ADD CONSTRAINT otp_factor_update_effects_action_check CHECK(action IN(1,2,3)) NOT VALID,
 ADD CONSTRAINT otp_factor_update_recovery_identity_check CHECK((action IN(1,3) AND recovery_identity IS NULL) OR (action=2 AND recovery_identity IS NOT NULL AND octet_length(recovery_identity)=32)) NOT VALID,
 ADD CONSTRAINT otp_factor_update_effects_after_authority_check CHECK((action IN(1,2) AND after_authority=before_authority+1) OR (action=3 AND after_authority=before_authority)) NOT VALID,
 ADD CONSTRAINT otp_factor_update_replacement_target CHECK((action=3 AND purpose='identity.mfa.factor-update' AND replacement_factor_id IS NOT NULL AND replacement_factor_id<>factor_id) OR (action IN(1,2) AND replacement_factor_id IS NULL)) NOT VALID,
 ADD CONSTRAINT otp_factor_update_replacement_factor FOREIGN KEY(tenant_id,user_id,replacement_factor_id) REFERENCES identity_mfa.otp_factors(tenant_id,user_id,factor_id) NOT VALID;
`

const otpReplacementValidationSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.otp_factors VALIDATE CONSTRAINT otp_factors_created_purpose_check;
ALTER TABLE identity_mfa.otp_factors VALIDATE CONSTRAINT otp_replacement_binding;
ALTER TABLE identity_mfa.otp_factors VALIDATE CONSTRAINT otp_replacement_predecessor;
ALTER TABLE identity_mfa.recovery_sets VALIDATE CONSTRAINT recovery_sets_created_purpose_check;
ALTER TABLE identity_mfa.otp_factor_update_effects VALIDATE CONSTRAINT otp_factor_update_effects_action_check;
ALTER TABLE identity_mfa.otp_factor_update_effects VALIDATE CONSTRAINT otp_factor_update_recovery_identity_check;
ALTER TABLE identity_mfa.otp_factor_update_effects VALIDATE CONSTRAINT otp_factor_update_effects_after_authority_check;
ALTER TABLE identity_mfa.otp_factor_update_effects VALIDATE CONSTRAINT otp_factor_update_replacement_target;
ALTER TABLE identity_mfa.otp_factor_update_effects VALIDATE CONSTRAINT otp_factor_update_replacement_factor;
`

const otpReplacementUniqueIndexSQL = `CREATE UNIQUE INDEX CONCURRENTLY otp_one_pending_replacement ON identity_mfa.otp_factors(tenant_id,user_id,replaces_factor_id) WHERE state=1 AND replaces_factor_id IS NOT NULL;`

const otpReplacementOTPPendingExpiryIndexSQL = `CREATE INDEX CONCURRENTLY otp_replacement_pending_user_expiry ON identity_mfa.otp_factors(tenant_id,user_id,enrollment_expires_at) WHERE state=1;`

const otpReplacementTOTPPendingExpiryIndexSQL = `CREATE INDEX CONCURRENTLY otp_replacement_totp_pending_user_expiry ON identity_mfa.totp_factors(tenant_id,user_id,enrollment_expires_at) WHERE state=1;`
