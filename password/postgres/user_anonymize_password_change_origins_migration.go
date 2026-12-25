package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordChangeOriginsMigrationSource appends the dedicated
// password-change custody index to authentic native password history. Allocate
// one permanent Version after Base, including any material/consumption phases.
// Install it before enabling unheld discovery; neither rows nor original
// migration bytes are changed. There is no backfill or new progress authority.
//
// The native Runner executes this single CREATE INDEX CONCURRENTLY outside a
// transaction. Ordinary writes remain available, but the build consumes I/O,
// storage and WAL, and can wait for older transactions. The migration caller
// owns its finite budget and scheduling. A failed/interrupted build can leave
// an invalid index: inspect its physical state and explicitly drop it
// concurrently before retrying. No IF NOT EXISTS silently adopts that state.
// Code rollback leaves the additive index; there is no destructive down SQL.
// Disable the reader before removing/rebuilding its index; catalog readiness
// is a rollout prerequisite, not protection against uncoordinated concurrent DDL.
type UserAnonymizePasswordChangeOriginsMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizePasswordChangeOriginsMigrationSource{}

// Load supplies immutable forward-only SQL without I/O. Unknown, changed,
// unordered or partial native predecessors return no history.
func (s UserAnonymizePasswordChangeOriginsMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Base == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, password.ErrPasswordWork
	}
	base := reflect.ValueOf(s.Base)
	switch base.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if base.IsNil() {
			return nil, password.ErrPasswordWork
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	if !validPasswordChangeOriginPredecessors(ctx, history, s.Version) {
		return nil, readerFailure(ctx)
	}
	step, err := migrations.NewMigration(s.Version, "identity_password_user_anonymize_change_origins_index", migrations.TransactionModeNone, userAnonymizePasswordChangeOriginsIndexSQL, "")
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

func validPasswordChangeOriginPredecessors(ctx context.Context, history []migrations.Migration, before migrations.Version) bool {
	if len(history) > migrations.MaxMigrationFiles-1 {
		return false
	}
	// The material owner already authenticates the native core, optional
	// profiles and complete consumption suffix. Remove only its exact complete
	// material phases for that validator, preserving every installed byte in
	// the returned history and all original version-order checks here.
	withoutMaterial := make([]migrations.Migration, 0, len(history))
	materialSteps := []struct{ name, sql string }{
		{"identity_password_user_anonymize_material_add", userAnonymizeMaterialAddSQL},
		{"identity_password_user_anonymize_material_validate", userAnonymizeMaterialValidateSQL},
		{"identity_password_user_anonymize_material_cutover", userAnonymizeMaterialCutoverSQL},
	}
	material := 0
	var previous migrations.Version
	for _, step := range history {
		if step.Version() <= previous || step.Version() >= before {
			return false
		}
		previous = step.Version()
		if material < len(materialSteps) && step.Name() == materialSteps[material].name {
			expected, err := migrations.NewMigration(step.Version(), step.Name(), migrations.TransactionModeDefault, materialSteps[material].sql, "")
			if err != nil || step != expected {
				return false
			}
			material++
			continue
		}
		withoutMaterial = append(withoutMaterial, step)
	}
	if material != 0 && material != len(materialSteps) {
		return false
	}
	return validUserAnonymizeMaterialPredecessors(ctx, withoutMaterial, before)
}

const userAnonymizePasswordChangeOriginsIndexSQL = `CREATE INDEX CONCURRENTLY replacements_user_anonymize_change_origins ON identity_password.replacements(tenant_id,user_id,command_id) WHERE purpose='identity.password.change';`
