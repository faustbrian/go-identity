package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeSigninRecordOriginsMigrationSource appends the retained native
// signin-record origin index to authentic living password history. Allocate one
// permanent Version after Base, including supported material/consumption phases
// and optional complete change/email-reset/phone-reset origin index suffixes in
// that order. Every predecessor remains byte-for-byte. This source deliberately
// does not consume signin-record disposal schema: deploy the index before that
// schema and before enabling unheld discovery. No backfill or new progress
// authority is introduced.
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
type UserAnonymizeSigninRecordOriginsMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeSigninRecordOriginsMigrationSource{}

// Load supplies immutable forward-only SQL without I/O. Unknown, changed,
// unordered or partial native predecessors return no history.
func (s UserAnonymizeSigninRecordOriginsMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	if !validSigninRecordOriginPredecessors(ctx, history, s.Version) {
		return nil, readerFailure(ctx)
	}
	step, err := migrations.NewMigration(s.Version, "identity_password_user_anonymize_signin_record_origins_index", migrations.TransactionModeNone, userAnonymizeSigninRecordOriginsIndexSQL, "")
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

func validSigninRecordOriginPredecessors(ctx context.Context, history []migrations.Migration, before migrations.Version) bool {
	if len(history) == 0 || len(history) > migrations.MaxMigrationFiles-1 {
		return false
	}
	last := history[len(history)-1]
	switch last.Name() {
	case "identity_password_user_anonymize_phone_reset_completion_origins_index":
		expected, err := migrations.NewMigration(last.Version(), last.Name(), migrations.TransactionModeNone, userAnonymizePhoneResetCompletionOriginsIndexSQL, "")
		if err != nil || last != expected || last.Version() >= before {
			return false
		}
		return validPhoneResetCompletionOriginPredecessors(ctx, history[:len(history)-1], last.Version())
	case "identity_password_user_anonymize_reset_completion_origins_index":
		expected, err := migrations.NewMigration(last.Version(), last.Name(), migrations.TransactionModeNone, userAnonymizePasswordResetCompletionOriginsIndexSQL, "")
		if err != nil || last != expected || last.Version() >= before {
			return false
		}
		return validPasswordResetCompletionOriginPredecessors(ctx, history[:len(history)-1], last.Version())
	default:
		// Reuse existing owners for the native core, optional purpose profiles,
		// complete material/consumption phases and optional change index. An
		// unknown disposal suffix is not a living predecessor for this index.
		return validPasswordResetCompletionOriginPredecessors(ctx, history, before)
	}
}

const userAnonymizeSigninRecordOriginsIndexSQL = `CREATE INDEX CONCURRENTLY signin_records_user_anonymize_origins ON identity_password.signin_records(tenant_id,user_id,command_id) WHERE record IS NOT NULL;`
