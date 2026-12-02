package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// TransferMigrationSource installs optional shard-local response-only transfer
// links after MigrationSource in the same schema. Permanently allocate Version
// in the composition's single migration history and install before enabling any
// transfer writer or reader. Existing tables, rows and SQL checksums are unchanged.
// The new empty table needs no backfill; rollback disables adoption and retains
// the links, with no destructive down migration. Load performs no IO and supports
// concurrent callers. Zero is invalid.
type TransferMigrationSource struct {
	// Schema selects the already installed session shard and scalar domains.
	Schema string
	// Version is the permanent unused allocation, between 1 and MaxInt64.
	Version migrations.Version
}

var _ migrations.Source = TransferMigrationSource{}

// Load returns one independently owned immutable transactional suffix. Invalid
// schema/version or nil context fails before composition; cancellation/deadline
// errors are preserved. Apply through the existing sole migrations Runner.
// Target canonicalization and exact origin authorization remain domain-owned;
// storage enforces bounded HTTPS ASCII, one audience and response-only delivery.
func (s TransferMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_transfer_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(transferSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_session_transfer_links", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

// FK creation briefly locks the existing sessions table; the local timeout
// bounds waiting without changing connection policy. Constraints and index are
// built only on this new empty table, so there is no populated-table validation
// or index scan under that lock. Cascades preserve existing session cleanup.
const transferSchemaSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.session_transfer_links(
 tenant_id @schema@.scope_id NOT NULL,
 child_session_id @schema@.scope_id NOT NULL,
 source_session_id @schema@.scope_id NOT NULL,
 source_version @schema@.version NOT NULL,
 source_family_version @schema@.version NOT NULL,
 target_origin text COLLATE "C" NOT NULL CHECK(octet_length(target_origin)<=2048 AND target_origin ~ '^https://[!-~]+$'),
 target_audience text COLLATE "C" NOT NULL CHECK(target_audience ~ '^[!-~]{1,128}$'),
 delivery text COLLATE "C" NOT NULL CHECK(delivery='response'),
 PRIMARY KEY(tenant_id,child_session_id),
 FOREIGN KEY(tenant_id,child_session_id) REFERENCES @schema@.sessions(tenant_id,session_id) ON DELETE CASCADE,
 FOREIGN KEY(tenant_id,source_session_id) REFERENCES @schema@.sessions(tenant_id,session_id) ON DELETE CASCADE,
 CHECK(child_session_id<>source_session_id)
);
CREATE INDEX session_transfer_source_order ON @schema@.session_transfer_links(tenant_id,source_session_id);
`
