package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeAccountMemberMigrationSource installs the optional subject-order
// index after AccountSetMigrationSource in the same Schema. Permanently allocate
// Version after the installed account-set history, and apply this prerequisite
// before enabling subject-scoped account-member enumeration. Existing history
// and rows are unchanged; there is no backfill or destructive downgrade.
// Reverting dependent code retains the index.
//
// Apply through the native migrations Runner, outside any enclosing transaction,
// with an operator-owned context bounded to the installation window. Concurrent
// creation permits reads and writes but scans live memberships, consumes build
// I/O and storage, and can wait for older transactions. Check long transactions
// and disk headroom before installation. Failure or cancellation can leave an
// invalid index: inspect pg_index.indisvalid and indisready plus the exact key
// columns, not just the index name. Recovery requires explicitly dropping an
// invalid index concurrently before retrying; an existing valid index requires
// explicit operator adoption. This source never silently adopts either state.
type UserAnonymizeAccountMemberMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeAccountMemberMigrationSource{}

// Load returns one immutable, forward-only, nontransactional index migration
// without I/O. Nil context, invalid schema and versions outside 1..MaxInt64
// produce no history; cancellation and deadline errors are preserved. Calls are
// safe concurrently and returned slices do not share caller-owned storage.
func (s UserAnonymizeAccountMemberMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_user_anonymize_account_member_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sql := strings.ReplaceAll(userAnonymizeAccountMemberIndexSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	migration, err := migrations.NewMigration(s.Version, "identity_session_account_subject_order", migrations.TransactionModeNone, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{migration}, nil
}

// AccountSetMigrationSource guarantees one membership per tenant/container/user.
// Reordering that existing unique key by subject gives a complete, stable
// container order without another slot or session tie-breaker.
const userAnonymizeAccountMemberIndexSQL = `CREATE INDEX CONCURRENTLY session_account_subject_order ON @schema@.session_account_members(tenant_id,user_id,container_id);`
