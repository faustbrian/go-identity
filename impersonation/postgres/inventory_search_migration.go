package impersonationpostgres

import (
	"context"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// GrantInventorySearchMigrationSource adds exact actor/target inventory indexes
// to an installed identity_impersonation.grants table. Its permanent versions
// 1 and 2 belong to a caller-selected migration namespace separate from the
// activation/lifecycle history. No constructor or Load call executes DDL, and
// earlier migration history, rows, constraints and writers remain unchanged.
//
// Load selects one concurrent index build per transaction-none step. Reads and
// writes remain available, but older transactions can delay each build and the
// build consumes scan I/O and storage. The caller owns bounded execution and
// must finish both steps before relying on indexed search. Failed or cancelled
// builds can leave invalid indexes: inspect pg_index.indisvalid, then explicitly
// remove an invalid index concurrently before retrying. Existing index names
// are never silently adopted, including valid indexes. No destructive downgrade
// is provided; reverting application code can retain the indexes.
type GrantInventorySearchMigrationSource struct{}

var _ migrations.Source = GrantInventorySearchMigrationSource{}

// Load returns fresh, stable forward-only index history without I/O. A nil
// context returns InvalidInputError; cancellation returns its cause and no
// history. Calls may run concurrently and retain no caller-owned mutable state.
func (GrantInventorySearchMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "impersonation_grant_inventory_search_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	actor, err := migrations.NewMigration(1, "grant_inventory_by_actor", migrations.TransactionModeNone, grantInventoryActorIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	target, err := migrations.NewMigration(2, "grant_inventory_by_target", migrations.TransactionModeNone, grantInventoryTargetIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{actor, target}, nil
}

// LoadOffline explicitly selects transactional index history for a disposable
// or offline installation, including Reference's atomic migration Plan/Apply.
// Ordinary CREATE INDEX blocks writes until the enclosing transaction ends.
// The five-second local lock timeout bounds acquisition, not build duration or
// transaction lifetime; the caller owns the offline window and bounded context.
//
// Both checksums differ from Load's concurrent history. Select one history
// before first installation; this method cannot replace already-applied online
// history at the same versions. Validation and ownership semantics match Load.
func (s GrantInventorySearchMigrationSource) LoadOffline(ctx context.Context) ([]migrations.Migration, error) {
	history, err := s.Load(ctx)
	if err != nil {
		return nil, err
	}
	for i, concurrent := range history {
		sql := "SET LOCAL lock_timeout = '5s';\n" + strings.Replace(concurrent.UpSQL(), "CREATE INDEX CONCURRENTLY ", "CREATE INDEX ", 1)
		step, err := migrations.NewMigration(concurrent.Version(), concurrent.Name(), migrations.TransactionModeDefault, sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history[i] = step
	}
	return history, nil
}

const grantInventoryActorIndexSQL = `CREATE INDEX CONCURRENTLY grant_inventory_by_actor ON identity_impersonation.grants(tenant_id,requester_id,grant_id);`

const grantInventoryTargetIndexSQL = `CREATE INDEX CONCURRENTLY grant_inventory_by_target ON identity_impersonation.grants(tenant_id,target_id,grant_id);`
