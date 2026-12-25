package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePhoneResetCompletionOriginsMigrationSource appends a dedicated
// phone reset-completion custody index to authentic native password history.
// Allocate one permanent Version after Base, including any material/consumption
// phases and optional complete change/EMAIL reset origin index suffixes, in that
// order. Base must include PhonePasswordResetMigrationSource's authentic material
// migration. Every accepted predecessor remains byte-for-byte. Install this
// index before enabling unheld phone reset-completion discovery; there is no
// backfill or new progress authority.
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
type UserAnonymizePhoneResetCompletionOriginsMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizePhoneResetCompletionOriginsMigrationSource{}

// Load supplies immutable forward-only SQL without I/O. Unknown, changed,
// unordered or partial native predecessors return no history.
func (s UserAnonymizePhoneResetCompletionOriginsMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	if !validPhoneResetCompletionOriginPredecessors(ctx, history, s.Version) {
		return nil, readerFailure(ctx)
	}
	step, err := migrations.NewMigration(s.Version, "identity_password_user_anonymize_phone_reset_completion_origins_index", migrations.TransactionModeNone, userAnonymizePhoneResetCompletionOriginsIndexSQL, "")
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

func validPhoneResetCompletionOriginPredecessors(ctx context.Context, history []migrations.Migration, before migrations.Version) bool {
	if len(history) == 0 || len(history) > migrations.MaxMigrationFiles-1 {
		return false
	}
	native := history
	last := native[len(native)-1]
	if last.Name() == "identity_password_user_anonymize_reset_completion_origins_index" {
		// Accept only the EMAIL discovery owner's exact complete suffix. Its
		// validator owns the optional earlier change index and native history.
		expected, err := migrations.NewMigration(last.Version(), last.Name(), migrations.TransactionModeNone, userAnonymizePasswordResetCompletionOriginsIndexSQL, "")
		if err != nil || last != expected || last.Version() >= before {
			return false
		}
		native, before = native[:len(native)-1], last.Version()
	}
	if !validPasswordResetCompletionOriginPredecessors(ctx, native, before) {
		return false
	}
	// The native core admits EMAIL resets, not phone resets. A valid core or
	// index history alone cannot establish the selected phone material schema.
	for _, step := range native {
		if step.Name() != "identity_password_phone_reset_material_effects" {
			continue
		}
		expected, err := migrations.NewMigration(step.Version(), step.Name(), migrations.TransactionModeDefault, phonePasswordResetMaterialSQL, "")
		return err == nil && step == expected
	}
	return false
}

const userAnonymizePhoneResetCompletionOriginsIndexSQL = `CREATE INDEX CONCURRENTLY replacements_user_anonymize_phone_reset_completion_origins ON identity_password.replacements(tenant_id,user_id,command_id) WHERE purpose='identity.phone.password-reset-complete';`
