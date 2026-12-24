package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// OrganizationDeletionSessionIndexMigrationSource installs the partial index
// the organization deletion session consumer reads: sessions that selected an
// organization, keyed by tenant, selected organization and session ID, so each
// pass and each revoked-session page reads only that organization's sessions.
// Install it after the base session history in the same Schema, before
// running the consumer.
//
// Apply outside any enclosing transaction with an operator-owned context
// bounded to the installation window. Concurrent creation permits reads and
// writes but scans the sessions table and can wait for older transactions.
// Failure or cancellation can leave an invalid index: inspect
// pg_index.indisvalid and indisready plus the exact key, drop an invalid index
// concurrently and retry. This source never silently adopts either state.
type OrganizationDeletionSessionIndexMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = OrganizationDeletionSessionIndexMigrationSource{}

// Load returns one immutable, forward-only, nontransactional index migration
// without I/O.
func (s OrganizationDeletionSessionIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_organization_deletion_index_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(organizationDeletionSessionIndexSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	migration, err := migrations.NewMigration(s.Version, "identity_session_organization_deletion_order", migrations.TransactionModeNone, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{migration}, nil
}

const organizationDeletionSessionIndexSQL = `CREATE INDEX CONCURRENTLY session_selected_organization_order ON @schema@.sessions(tenant_id,(record->'Authority'->>'ActiveOrganizationID'),session_id) WHERE (record->'Authority'->>'ActiveOrganizationID')<>'';`
