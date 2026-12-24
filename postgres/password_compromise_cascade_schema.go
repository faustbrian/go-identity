package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PasswordCompromiseCascadeMigrationSource extends the existing status
// cascade storage with the password compromise cascade's scope. Base must
// retain the exact status and identifier-removal schemas; installed phone
// removal, phone change and factor reset schemas are optional and preserved.
// It must run after all of them: those sources rebuild the same scope check
// and refuse to follow this one, so factor reset, phone removal and phone
// change cannot be added to a deployment after it. A deployment selecting any
// of them must allocate their versions below Version (Reference allocates its
// catalog versions to match). Expansion protects new writes with NOT VALID
// superset checks; validation scans separately. There is no backfill,
// downgrade or consumer acknowledgement here.
type PasswordCompromiseCascadeMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

var _ migrations.Source = PasswordCompromiseCascadeMigrationSource{}

const (
	passwordCompromiseCascadeExpandName   = "identity_password_compromise_cascade_expand"
	passwordCompromiseCascadeValidateName = "identity_password_compromise_cascade_validate"
)

// Load preserves selected immutable history and appends expansion and
// validation. Invalid, substituted or out-of-order prerequisites return no
// partial result.
func (s PasswordCompromiseCascadeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	invalid := identity.InvalidInputError{Field: "password_compromise_cascade_migration"}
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
	var status, identifier, phoneRemoval, phoneChange, factorExpand, factorValidate bool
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
			if !identifier || phoneRemoval || factorExpand {
				return nil, invalid
			}
			phoneRemoval, expected = true, phoneRemovalCascadeSQL
		case "identity_phone_change_cascade":
			if !phoneRemoval || phoneChange || factorExpand {
				return nil, invalid
			}
			phoneChange, expected = true, phoneChangeCascadeSQL
		case "identity_factor_reset_cascade_expand":
			if !identifier || factorExpand {
				return nil, invalid
			}
			factorExpand = true
		case "identity_factor_reset_cascade_validate":
			if !factorExpand || factorValidate {
				return nil, invalid
			}
			factorValidate, expected = true, factorResetCascadeValidateSQL
		case passwordCompromiseCascadeExpandName, passwordCompromiseCascadeValidateName:
			return nil, invalid
		}
		if expected != "" && (step.UpSQL() != expected || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault) {
			return nil, invalid
		}
	}
	if !identifier || factorExpand != factorValidate {
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	events := []string{"'identity.suspended.v1'", "'identity.restored.v1'", "'identifier.removed.v1'"}
	if phoneChange {
		events = append(events, "'identifier.changed.v1'")
	}
	if factorExpand {
		events = append(events, "'factor.reset.v1'")
	}
	events = append(events, "'password.compromised.v1'")
	list := events[0]
	for _, event := range events[1:] {
		list += "," + event
	}
	removalScope := factorResetCascadeEmailRemovalScopeSQL
	if phoneRemoval {
		removalScope = factorResetCascadePhoneRemovalScopeSQL
	}
	changeScope := ""
	if phoneChange {
		changeScope = factorResetCascadePhoneChangeScopeSQL
	}
	factorScope := ""
	if factorExpand {
		factorScope = passwordCompromiseCascadeFactorScopeSQL
	}
	expandSQL := factorResetCascadeExpandPrefixSQL + "  (trigger_event_type IN (" + list + ")) NOT VALID,\n" +
		factorResetCascadeStatusScopeSQL + removalScope + changeScope + factorScope + passwordCompromiseCascadeScopeSQL
	result := append([]migrations.Migration(nil), history...)
	for _, stage := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.Version, passwordCompromiseCascadeExpandName, expandSQL},
		{s.ValidationVersion, passwordCompromiseCascadeValidateName, factorResetCascadeValidateSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, migrations.TransactionModeDefault, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// passwordCompromiseFollows reports a history that already holds the password
// compromise cascade, which every source rebuilding the scope check must
// refuse to follow so it cannot drop that arm.
func passwordCompromiseFollows(history []migrations.Migration) bool {
	for _, step := range history {
		if step.Name() == passwordCompromiseCascadeExpandName || step.Name() == passwordCompromiseCascadeValidateName {
			return true
		}
	}
	return false
}

const passwordCompromiseCascadeFactorScopeSQL = `  (cascade_kind='lifecycle.cascade.factor_reset' AND authority_dimension='factor'
   AND identifier_id IS NULL AND operation='identity.admin.mfa-reset'
   AND trigger_event_type='factor.reset.v1') OR
`

const passwordCompromiseCascadeScopeSQL = `  (cascade_kind='lifecycle.cascade.password_compromise' AND authority_dimension='credential'
   AND identifier_id IS NULL AND operation='identity.password.mark-compromised'
   AND trigger_event_type='password.compromised.v1')) NOT VALID;
`
