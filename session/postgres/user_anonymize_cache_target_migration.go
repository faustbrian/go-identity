package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeCacheTargetMigrationSource installs the optional full issuance
// subject-order index after IssueMigrationSource in the same Schema. Allocate
// Version permanently after installed history and compose it with the native
// migrations Runner. It adds no columns, consumer, progress or acknowledgement;
// original issuance history remains intact. There is no destructive downgrade.
//
// Apply outside any enclosing transaction with an operator-owned context bounded
// to the installation window. Concurrent creation permits reads and writes but
// scans retained issuances, consumes build I/O and storage, and can wait for old
// transactions. Check long transactions and disk headroom before installation.
// Failure or cancellation can leave an invalid index: inspect pg_index validity,
// readiness and exact ordered keys, not just its name. Explicitly drop an invalid
// index concurrently before retrying; an existing valid index needs explicit
// operator adoption. This source silently adopts neither state.
type UserAnonymizeCacheTargetMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeCacheTargetMigrationSource{}

// Load returns one immutable, forward-only, nontransactional index migration
// without I/O. Invalid schema/version or nil context produces no history;
// cancellation and deadline errors are preserved. Calls are safe concurrently
// and returned slices do not alias caller-owned storage.
func (s UserAnonymizeCacheTargetMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_cache_target_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(userAnonymizeCacheTargetIndexSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	migration, err := migrations.NewMigration(s.Version, "identity_session_issuances_subject_order", migrations.TransactionModeNone, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{migration}, nil
}

// IssueMigrationSource guarantees unique (tenant_id,session_id). Ordering by
// subject and that ID therefore needs no command/family tie-breaker, and a full
// index keeps targets available after any live session payload is removed.
const userAnonymizeCacheTargetIndexSQL = `CREATE INDEX CONCURRENTLY session_issuances_subject_order ON @schema@.session_issuances(tenant_id,user_id,session_id);`
