package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizePasswordResetCompletionOriginsMigrationSource appends a dedicated
// EMAIL reset-completion custody index to authentic native password history.
// Allocate one permanent Version after Base, including any material/consumption
// phases and the optional complete password-change origin index suffix. Earlier
// history, including that change index, is retained byte-for-byte. Install this
// index before enabling unheld reset-completion discovery; there is no backfill
// or new progress authority.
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
type UserAnonymizePasswordResetCompletionOriginsMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizePasswordResetCompletionOriginsMigrationSource{}

// Load supplies immutable forward-only SQL without I/O. Unknown, changed,
// unordered or partial native predecessors return no history.
func (s UserAnonymizePasswordResetCompletionOriginsMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	if !validPasswordResetCompletionOriginPredecessors(ctx, history, s.Version) {
		return nil, readerFailure(ctx)
	}
	step, err := migrations.NewMigration(s.Version, "identity_password_user_anonymize_reset_completion_origins_index", migrations.TransactionModeNone, userAnonymizePasswordResetCompletionOriginsIndexSQL, "")
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

func validPasswordResetCompletionOriginPredecessors(ctx context.Context, history []migrations.Migration, before migrations.Version) bool {
	if len(history) > migrations.MaxMigrationFiles-1 {
		return false
	}
	if len(history) == 0 {
		return false
	}
	last := history[len(history)-1]
	if last.Name() != "identity_password_user_anonymize_change_origins_index" {
		return validPasswordChangeOriginPredecessors(ctx, history, before)
	}
	// The change index is a separate owner, not a generic arbitrary suffix.
	// Authenticate its exact SQL/mode and its complete native prefix using
	// that owner's validator; the returned history still includes every byte.
	expected, err := migrations.NewMigration(last.Version(), last.Name(), migrations.TransactionModeNone, userAnonymizePasswordChangeOriginsIndexSQL, "")
	if err != nil || last != expected || last.Version() >= before {
		return false
	}
	return validPasswordChangeOriginPredecessors(ctx, history[:len(history)-1], last.Version())
}

const userAnonymizePasswordResetCompletionOriginsIndexSQL = `CREATE INDEX CONCURRENTLY replacements_user_anonymize_reset_completion_origins ON identity_password.replacements(tenant_id,user_id,command_id) WHERE purpose='identity.password.reset-complete';`
