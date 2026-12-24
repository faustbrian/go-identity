package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// FactorResetCascadeMigrationSource explicitly extends the existing status
// cascade storage, not its runtime selection. Base must retain exact status and
// identifier-removal schemas; installed phone removal/change schemas are optional
// and preserved, never implicitly activated. Permanently allocate both versions
// after every installed predecessor and apply both before enabling reset writes.
// Expansion protects new writes immediately with NOT VALID superset checks;
// validation scans separately from the exclusive metadata lock. The bounded
// runner owns statement deadlines. Runtime rollback may retain this schema;
// there is no backfill, destructive downgrade or consumer acknowledgement here.
type FactorResetCascadeMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

var _ migrations.Source = FactorResetCascadeMigrationSource{}

// Load preserves selected immutable history and appends expansion/validation.
// Invalid, substituted or out-of-order prerequisites return no partial result.
func (s FactorResetCascadeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "factor_reset_cascade_migration"}
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	var previous migrations.Version
	var status, identifier, phoneRemoval, phoneChange bool
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= s.Version {
			return nil, invalid
		}
		previous = step.Version()
		var expected string
		switch step.Name() {
		case "identity_status_admission":
			if status || identifier {
				return nil, invalid
			}
			status, expected = true, statusSchemaSQL
		case "identity_identifier_removal_cascade":
			if !status || identifier {
				return nil, invalid
			}
			identifier, expected = true, identifierRemovalCascadeSchemaSQL
		case "identity_phone_removal_cascade":
			if !identifier || phoneRemoval {
				return nil, invalid
			}
			phoneRemoval, expected = true, phoneRemovalCascadeSQL
		case "identity_phone_change_cascade":
			if !phoneRemoval || phoneChange {
				return nil, invalid
			}
			phoneChange, expected = true, phoneChangeCascadeSQL
		case "identity_factor_reset_cascade_expand", "identity_factor_reset_cascade_validate", passwordCompromiseCascadeExpandName, passwordCompromiseCascadeValidateName:
			// The password compromise cascade's scope arm must not be dropped by
			// a later rebuild of the same check.
			return nil, invalid
		}
		if expected != "" && (step.UpSQL() != expected || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault) {
			return nil, invalid
		}
	}
	if !identifier {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	removalScope := factorResetCascadeEmailRemovalScopeSQL
	events := factorResetCascadeRemovalEventsSQL
	changeScope := ""
	if phoneRemoval {
		removalScope = factorResetCascadePhoneRemovalScopeSQL
	}
	if phoneChange {
		events = factorResetCascadePhoneChangeEventsSQL
		changeScope = factorResetCascadePhoneChangeScopeSQL
	}
	expandSQL := factorResetCascadeExpandPrefixSQL + events + factorResetCascadeStatusScopeSQL + removalScope + changeScope + factorResetCascadeScopeSQL
	result := append([]migrations.Migration(nil), history...)
	for _, stage := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.Version, "identity_factor_reset_cascade_expand", expandSQL},
		{s.ValidationVersion, "identity_factor_reset_cascade_validate", factorResetCascadeValidateSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, migrations.TransactionModeDefault, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

const factorResetCascadeExpandPrefixSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity.status_cascades
 DROP CONSTRAINT status_cascades_trigger_event_type_check,
 ADD CONSTRAINT status_cascades_trigger_event_type_check CHECK
`

const factorResetCascadeRemovalEventsSQL = `  (trigger_event_type IN ('identity.suspended.v1','identity.restored.v1','identifier.removed.v1','factor.reset.v1')) NOT VALID,
`
const factorResetCascadePhoneChangeEventsSQL = `  (trigger_event_type IN ('identity.suspended.v1','identity.restored.v1','identifier.removed.v1','identifier.changed.v1','factor.reset.v1')) NOT VALID,
`
const factorResetCascadeStatusScopeSQL = ` DROP CONSTRAINT identity_cascade_scope,
 ADD CONSTRAINT identity_cascade_scope CHECK (
  (cascade_kind='status' AND authority_dimension='user' AND identifier_id IS NULL
   AND trigger_event_type IN ('identity.suspended.v1','identity.restored.v1')) OR
`
const factorResetCascadeEmailRemovalScopeSQL = `  (cascade_kind='lifecycle.cascade.identifier_remove' AND authority_dimension='identifier'
   AND identifier_id IS NOT NULL AND operation='identity.email.address-remove'
   AND trigger_event_type='identifier.removed.v1') OR
`
const factorResetCascadePhoneRemovalScopeSQL = `  (cascade_kind='lifecycle.cascade.identifier_remove' AND authority_dimension='identifier'
   AND identifier_id IS NOT NULL
   AND operation IN ('identity.email.address-remove','identity.phone.remove')
   AND trigger_event_type='identifier.removed.v1') OR
`
const factorResetCascadePhoneChangeScopeSQL = `  (cascade_kind='lifecycle.cascade.identifier_change' AND authority_dimension='identifier'
   AND identifier_id IS NOT NULL AND operation='identity.phone.update'
   AND trigger_event_type='identifier.changed.v1') OR
`
const factorResetCascadeScopeSQL = `  (cascade_kind='lifecycle.cascade.factor_reset' AND authority_dimension='factor'
   AND identifier_id IS NULL AND operation='identity.admin.mfa-reset'
   AND trigger_event_type='factor.reset.v1')) NOT VALID;
`
const factorResetCascadeValidateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE identity.status_cascades
 VALIDATE CONSTRAINT status_cascades_trigger_event_type_check,
 VALIDATE CONSTRAINT identity_cascade_scope;
`
