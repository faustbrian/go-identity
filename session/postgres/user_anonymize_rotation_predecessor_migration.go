package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeRotationPredecessorMigrationSource installs the unique predecessor
// lookup after RotationMigrationSource in the same Schema. Permanently allocate
// Version after the installed history and compose both sources with the native
// migrations Runner. applyRotation writes exactly one retired predecessor per
// tenant/rotation command; this index enforces that cardinality and supplies the
// recovery join's access path without rewriting retained evidence or snapshots.
// There is no destructive downgrade; reverting code retains the index.
//
// Apply outside any enclosing transaction with an operator-owned context bounded
// to the installation window. Concurrent creation permits ordinary reads and
// writes but scans retained predecessors, consumes build I/O/storage and can wait
// for older transactions. Check long transactions and disk headroom first.
// Inconsistent historical duplicates fail installation rather than being chosen
// or repaired. Failure or cancellation can leave an invalid index: inspect
// pg_index.indisvalid and indisready plus its exact unique keys. Recovery needs
// explicitly dropping that invalid index concurrently and separately resolving
// inconsistent evidence before retrying. An existing valid index needs explicit
// operator adoption; this source never silently adopts either index state.
type UserAnonymizeRotationPredecessorMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeRotationPredecessorMigrationSource{}

// Load returns one immutable, forward-only, nontransactional index migration
// without I/O. Nil context, invalid schema and versions outside 1..MaxInt64
// produce no history; cancellation and deadline errors are preserved. Calls are
// safe concurrently and returned slices do not share caller-owned storage.
func (s UserAnonymizeRotationPredecessorMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_rotation_predecessor_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sql := strings.ReplaceAll(userAnonymizeRotationPredecessorIndexSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	migration, err := migrations.NewMigration(s.Version, "identity_session_rotations_predecessor", migrations.TransactionModeNone, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{migration}, nil
}

const userAnonymizeRotationPredecessorIndexSQL = `CREATE UNIQUE INDEX CONCURRENTLY retired_tokens_rotation_command ON @schema@.retired_tokens(tenant_id,command_id);`
