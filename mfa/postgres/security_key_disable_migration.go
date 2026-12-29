package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SecurityKeyDisableMigrationSource extends, after
// SecurityKeyFactorUpdateMigrationSource, security-key step-up proofs and the
// removal effect history to MFA disable: a disable proof binds one target
// factor like a factor-management proof, and a disable effect row records
// its one/all target. Allocate Version, ValidationVersion and CutoverVersion
// permanently in that namespace, and install all three before selecting
// SecurityKeyActiveStepUpConfig.Disable or SecurityKeyDisableService.
//
// The wider CHECKs replace the old ones in three steps. Version adds them
// under new names NOT VALID, beside a nullable disable_target column without
// an inline CHECK, under a short lock timeout; the old CHECKs stay and keep
// refusing disable. ValidationVersion validates the new CHECKs, scanning
// without blocking writes. CutoverVersion then drops the old CHECKs, which
// lets disable rows in, and renames each replacement to the canonical name
// it replaced. Code on the previous schema keeps working throughout:
// it writes only rows every old and new CHECK admits. No records are
// backfilled and no destructive downgrade is supplied.
type SecurityKeyDisableMigrationSource struct {
	Base                                       migrations.Source
	Version, ValidationVersion, CutoverVersion migrations.Version
}

// Load preserves predecessor bytes and returns the expand, validate and
// cutover steps. A history without the removal effect storage, unordered or
// conflicting versions, typed-nil Base and canceled contexts deny without
// partial history.
func (s SecurityKeyDisableMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilEnrollmentPrimary(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.CutoverVersion <= s.ValidationVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 || len(history) >= migrations.MaxMigrationFiles-2 {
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
	if !seen["identity_mfa_security_key_factor_update_effects"] {
		return nil, invalidAuthority()
	}
	var out []migrations.Migration
	for _, step := range []struct {
		version   migrations.Version
		name, sql string
	}{
		{s.Version, "identity_mfa_security_key_disable", securityKeyDisableExpandSQL},
		{s.ValidationVersion, "identity_mfa_security_key_disable_validate", securityKeyDisableValidateSQL},
		{s.CutoverVersion, "identity_mfa_security_key_disable_cutover", securityKeyDisableCutoverSQL},
	} {
		m, err := migrations.NewMigration(step.version, step.name, migrations.TransactionModeDefault, step.sql, "")
		if err != nil {
			return nil, invalidAuthority()
		}
		out = append(out, m)
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), out...), nil
}

// securityKeyDisableExpandSQL is metadata-only: a nullable column and NOT
// VALID CHECKs under new names, beside the old CHECKs.
const securityKeyDisableExpandSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.security_key_factor_verifications
 ADD CONSTRAINT security_key_factor_verifications_used_purpose_v2
  CHECK(used_purpose IN('identity.organization.archive','identity.organization.restore','identity.organization.delete','identity.organization.owner-transfer','identity.mfa.factor-update','identity.mfa.disable')) NOT VALID,
 ADD CONSTRAINT security_key_factor_verifications_target_use_v2
  CHECK(used_purpose IS NULL OR (target_factor_id IS NOT NULL)=(used_purpose IN('identity.mfa.factor-update','identity.mfa.disable'))) NOT VALID;
ALTER TABLE identity_mfa.security_key_factor_update_effects
 ADD COLUMN disable_target smallint,
 ADD CONSTRAINT security_key_factor_update_effects_purpose_v2
  CHECK(purpose IN('identity.mfa.factor-update','identity.mfa.disable')) NOT VALID,
 ADD CONSTRAINT security_key_factor_update_effects_disable_target
  CHECK((disable_target IS NOT NULL)=(purpose='identity.mfa.disable') AND (disable_target IS NULL OR disable_target IN(1,2))) NOT VALID;
`

// securityKeyDisableValidateSQL scans under SHARE UPDATE EXCLUSIVE, which
// blocks no reads or writes.
const securityKeyDisableValidateSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.security_key_factor_verifications VALIDATE CONSTRAINT security_key_factor_verifications_used_purpose_v2;
ALTER TABLE identity_mfa.security_key_factor_verifications VALIDATE CONSTRAINT security_key_factor_verifications_target_use_v2;
ALTER TABLE identity_mfa.security_key_factor_update_effects VALIDATE CONSTRAINT security_key_factor_update_effects_purpose_v2;
ALTER TABLE identity_mfa.security_key_factor_update_effects VALIDATE CONSTRAINT security_key_factor_update_effects_disable_target;
`

// securityKeyDisableCutoverSQL drops only the old CHECKs the validated new
// ones replace, and refuses to run unless all four are validated, then gives
// each replacement the canonical name it replaces, so readiness and later
// migrations name one set on every database; dropping and renaming a CHECK
// take a brief ACCESS EXCLUSIVE lock and scan nothing.
const securityKeyDisableCutoverSQL = `SET LOCAL lock_timeout = '5s';
DO $guard$ BEGIN
 IF (SELECT count(*) FROM pg_catalog.pg_constraint WHERE contype='c' AND convalidated AND (
   conrelid='identity_mfa.security_key_factor_verifications'::regclass AND conname IN('security_key_factor_verifications_used_purpose_v2','security_key_factor_verifications_target_use_v2')
   OR conrelid='identity_mfa.security_key_factor_update_effects'::regclass AND conname IN('security_key_factor_update_effects_purpose_v2','security_key_factor_update_effects_disable_target')))<>4 THEN
  RAISE EXCEPTION 'security-key disable CHECKs are not validated';
 END IF;
END $guard$;
ALTER TABLE identity_mfa.security_key_factor_verifications
 DROP CONSTRAINT security_key_factor_verifications_used_purpose_check,
 DROP CONSTRAINT security_key_factor_verifications_target_use;
ALTER TABLE identity_mfa.security_key_factor_verifications RENAME CONSTRAINT security_key_factor_verifications_used_purpose_v2 TO security_key_factor_verifications_used_purpose_check;
ALTER TABLE identity_mfa.security_key_factor_verifications RENAME CONSTRAINT security_key_factor_verifications_target_use_v2 TO security_key_factor_verifications_target_use;
ALTER TABLE identity_mfa.security_key_factor_update_effects
 DROP CONSTRAINT security_key_factor_update_effects_purpose_check;
ALTER TABLE identity_mfa.security_key_factor_update_effects RENAME CONSTRAINT security_key_factor_update_effects_purpose_v2 TO security_key_factor_update_effects_purpose_check;
`
