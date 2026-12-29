package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SecurityKeyStepUpTargetMigrationSource extends security-key step-up proof
// storage, after SecurityKeyStepUpMigrationSource, with factor-management
// proofs: a proof binds either one organization (an owner action) or one
// target factor (identity.mfa.factor-update), never both, and a factor-
// management proof may be used only by factor management. Allocate Version
// and ValidationVersion permanently in that namespace. Install both steps
// before selecting SecurityKeyActiveStepUpConfig.FactorUpdate.
//
// Version only expands: organization_id becomes nullable, the nullable
// target_factor_id column is added without an inline CHECK (which would scan
// under ACCESS EXCLUSIVE), and its format, the new and the widened CHECKs are
// added NOT VALID under a short lock timeout. Code on the previous schema keeps
// working throughout: it always writes an organization and no target, which
// every new CHECK admits. ValidationVersion validates those CHECKs in a
// separate step, after Version, scanning without blocking writes. No records
// are backfilled and no destructive downgrade is supplied.
type SecurityKeyStepUpTargetMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load preserves predecessor bytes and returns the expand and validate
// steps. A history without step-up proof storage, unordered or conflicting
// versions, typed-nil Base and canceled contexts deny without partial
// history.
func (s SecurityKeyStepUpTargetMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilEnrollmentPrimary(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 || len(history) >= migrations.MaxMigrationFiles-1 {
		return nil, invalidAuthority()
	}
	canonical, err := (MigrationSource{Version: history[0].Version()}).Load(ctx)
	if err != nil || history[0] != canonical[0] {
		return nil, invalidAuthority()
	}
	var previous migrations.Version
	seen := make(map[string]bool, len(history))
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version || seen[step.Name()] {
			return nil, invalidAuthority()
		}
		previous, seen[step.Name()] = step.Version(), true
	}
	if !seen["identity_mfa_security_key_step_up_proofs"] {
		return nil, invalidAuthority()
	}
	expand, err := migrations.NewMigration(s.Version, "identity_mfa_security_key_step_up_targets", migrations.TransactionModeDefault, securityKeyStepUpTargetSQL, "")
	if err != nil {
		return nil, invalidAuthority()
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_security_key_step_up_targets_validate", migrations.TransactionModeDefault, securityKeyStepUpTargetValidateSQL, "")
	if err != nil {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), expand, validate), nil
}

// securityKeyStepUpTargetSQL is metadata-only on the existing table: a
// nullable column, a dropped NOT NULL and NOT VALID CHECKs.
const securityKeyStepUpTargetSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.security_key_factor_verifications
 ALTER COLUMN organization_id DROP NOT NULL,
 ADD COLUMN target_factor_id text COLLATE "C",
 ADD CONSTRAINT security_key_factor_verifications_target_format
  CHECK(target_factor_id IS NULL OR target_factor_id ~ '^[A-Za-z0-9_-]{22}$') NOT VALID,
 DROP CONSTRAINT security_key_factor_verifications_used_purpose_check,
 ADD CONSTRAINT security_key_factor_verifications_used_purpose_check
  CHECK(used_purpose IN('identity.organization.archive','identity.organization.restore','identity.organization.delete','identity.organization.owner-transfer','identity.mfa.factor-update')) NOT VALID,
 ADD CONSTRAINT security_key_factor_verifications_one_record
  CHECK(num_nonnulls(organization_id,target_factor_id)=1) NOT VALID,
 ADD CONSTRAINT security_key_factor_verifications_target_use
  CHECK(used_purpose IS NULL OR (target_factor_id IS NOT NULL)=(used_purpose='identity.mfa.factor-update')) NOT VALID;
`

// securityKeyStepUpTargetValidateSQL scans under SHARE UPDATE EXCLUSIVE,
// which blocks no reads or writes.
const securityKeyStepUpTargetValidateSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.security_key_factor_verifications VALIDATE CONSTRAINT security_key_factor_verifications_used_purpose_check;
ALTER TABLE identity_mfa.security_key_factor_verifications VALIDATE CONSTRAINT security_key_factor_verifications_one_record;
ALTER TABLE identity_mfa.security_key_factor_verifications VALIDATE CONSTRAINT security_key_factor_verifications_target_use;
ALTER TABLE identity_mfa.security_key_factor_verifications VALIDATE CONSTRAINT security_key_factor_verifications_target_format;
`
