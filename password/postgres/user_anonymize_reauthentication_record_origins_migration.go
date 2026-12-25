package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeReauthenticationRecordOriginsMigrationSource appends the retained
// native password-verification origin index after complete authentic
// UserAnonymizeReauthenticationRecordMigrationSource Add/Validate/Cutover phases.
// Allocate one permanent Version after Base. All published predecessors remain
// byte-for-byte; no backfill or new cleanup authority is introduced. This is
// optional schema: install it before enabling unheld native origin discovery.
//
// The native Runner executes this single CREATE INDEX CONCURRENTLY outside a
// transaction. Ordinary writes remain available; the build consumes I/O, storage
// and WAL and may wait for older transactions. The migration caller owns its
// finite budget, scheduling and headroom. A failed/interrupted build can leave
// an invalid index: inspect its physical state and explicitly drop it
// concurrently before retrying. No IF NOT EXISTS adopts untrusted state. Code
// rollback leaves this additive index and the existing disposition schema; no
// destructive down SQL is provided. Disable the reader before rebuilding or
// removing its index: catalog readiness is not protection against concurrent DDL.
type UserAnonymizeReauthenticationRecordOriginsMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeReauthenticationRecordOriginsMigrationSource{}

// Load supplies immutable forward-only SQL without I/O. Unknown, changed,
// unordered or partial native predecessors return no executable history.
func (s UserAnonymizeReauthenticationRecordOriginsMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	valid := validReauthenticationRecordOriginPredecessors(ctx, history, s.Version)
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	if !valid {
		return nil, password.ErrPasswordWork
	}
	step, err := migrations.NewMigration(s.Version, "identity_password_user_anonymize_reauthentication_record_origins_index", migrations.TransactionModeNone, userAnonymizeReauthenticationRecordOriginsIndexSQL, "")
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

func validReauthenticationRecordOriginPredecessors(ctx context.Context, history []migrations.Migration, before migrations.Version) bool {
	phases := userAnonymizeReauthenticationRecordPhases()
	if len(history) <= len(phases) || len(history) > migrations.MaxMigrationFiles-1 {
		return false
	}
	start := len(history) - len(phases)
	for i := len(phases) - 1; i >= 0; i-- {
		actual := history[start+i]
		expected, err := migrations.NewMigration(actual.Version(), phases[i].name, migrations.TransactionModeDefault, phases[i].sql, "")
		if err != nil || actual != expected || actual.Version() >= before {
			return false
		}
		before = actual.Version()
	}
	return validUserAnonymizeReauthenticationRecordPredecessors(ctx, history[:start], before)
}

const userAnonymizeReauthenticationRecordOriginsIndexSQL = `CREATE INDEX CONCURRENTLY reauthentication_records_user_anonymize_origins ON identity_password.reauthentication_records(tenant_id,user_id,command_id) WHERE record IS NOT NULL AND purpose='identity.password.verify';`
