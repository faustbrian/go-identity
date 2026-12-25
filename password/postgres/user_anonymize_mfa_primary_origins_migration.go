package passwordpostgres

import (
	"context"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizeMFAPrimaryOriginsMigrationSource appends the concurrent
// discovery index after the complete MFA primary disposition history. Its
// exact binary seek covers only retained originals. The index is not an
// erasure, acknowledgement or activation record.
//
// Allocate a permanent Version after Base. Run this nontransactional phase
// before enabling unheld discovery. The caller owns a finite deployment
// budget; concurrent index creation consumes storage and I/O and can wait
// for older transactions. A failed build can leave an invalid index; inspect
// and explicitly remove that invalid index before retrying. It must not be
// silently adopted. Code rollback disables discovery and leaves the index.
type UserAnonymizeMFAPrimaryOriginsMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeMFAPrimaryOriginsMigrationSource{}

// Load supplies immutable forward-only SQL without accessing PostgreSQL.
// Unknown, changed, unordered or incomplete predecessors fail closed.
func (s UserAnonymizeMFAPrimaryOriginsMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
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
	if !validUserAnonymizeMFAPrimaryOriginsPredecessors(ctx, history, s.Version) {
		return nil, readerFailure(ctx)
	}
	step, err := migrations.NewMigration(s.Version, "identity_password_user_anonymize_mfa_primary_origins_index",
		migrations.TransactionModeNone, userAnonymizeMFAPrimaryOriginsIndexSQL, "")
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

func validUserAnonymizeMFAPrimaryOriginsPredecessors(ctx context.Context, history []migrations.Migration, before migrations.Version) bool {
	phases := userAnonymizeMFAPrimaryRecordPhases()
	if len(history) <= len(phases) || len(history) > migrations.MaxMigrationFiles-1 {
		return false
	}
	offset := len(history) - len(phases)
	for i := len(phases) - 1; i >= 0; i-- {
		actual, phase := history[offset+i], phases[i]
		expected, err := migrations.NewMigration(actual.Version(), phase.name, migrations.TransactionModeDefault, phase.sql, "")
		if err != nil || actual != expected || actual.Version() >= before {
			return false
		}
		before = actual.Version()
	}
	return validUserAnonymizeMFAPrimaryRecordPredecessors(ctx, history[:offset], before)
}

const userAnonymizeMFAPrimaryOriginsIndexSQL = `CREATE INDEX CONCURRENTLY mfa_primary_records_user_anonymize_origins ON identity_password.mfa_primary_records(tenant_id,user_id,command_id) WHERE record IS NOT NULL;`
