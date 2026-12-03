package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// AccountSetMigrationSource installs optional shard-local session account sets
// after MigrationSource in the same schema. Permanently allocate Version in the
// composition's single migration history and install before enabling any account
// set writer or reader. Existing tables, rows and SQL checksums are unchanged.
// The empty tables need no backfill; rollback disables adoption and retains the
// sets, with no destructive down migration. Load performs no IO, supports
// concurrent callers and rejects zero values.
type AccountSetMigrationSource struct {
	// Schema selects the already installed session shard and scalar domains.
	Schema string
	// Version is the permanent unused allocation, between 1 and MaxInt64.
	Version migrations.Version
}

var _ migrations.Source = AccountSetMigrationSource{}

// Load returns one independently owned immutable transactional suffix. Invalid
// schema/version or nil context fails before composition; cancellation/deadline
// errors are preserved. Apply through the existing sole migrations Runner.
// Canonical exact origin authorization remains domain-owned; storage preserves
// bounded HTTPS ASCII text and one audience without normalizing either value.
func (s AccountSetMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_account_set_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(accountSetSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_session_account_sets", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

// All constraints and indexes belong to these new empty tables. The only ALTER
// closes their circular active-member reference under the local lock bound.
// There are deliberately no foreign keys to session, family or user records:
// independently revoking or pruning originals must not mutate set CAS state or
// block their cleanup. Account-set use rechecks current runtime authority.
const accountSetSchemaSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.session_account_sets(
 tenant_id @schema@.scope_id NOT NULL,
 container_id @schema@.scope_id NOT NULL CHECK(octet_length(container_id)>=16),
 origin text COLLATE "C" NOT NULL CHECK(octet_length(origin)<=2048 AND origin ~ '^https://[!-~]+$'),
 audience text COLLATE "C" NOT NULL CHECK(octet_length(audience) BETWEEN 1 AND 256 AND audience ~ '^[!-~]+$'),
 set_version @schema@.version NOT NULL,
 digest_version bigint NOT NULL CHECK(digest_version BETWEEN 1 AND 4294967295),
 digest bytea NOT NULL CHECK(octet_length(digest)=32 AND digest<>decode(repeat('00',32),'hex')),
 created_at @schema@.instant NOT NULL,
 expires_at @schema@.instant NOT NULL,
 active_session_id @schema@.scope_id,
 PRIMARY KEY(tenant_id,container_id),
 CHECK(expires_at>created_at)
);
CREATE TABLE @schema@.session_account_members(
 tenant_id @schema@.scope_id NOT NULL,
 container_id @schema@.scope_id NOT NULL,
 slot smallint NOT NULL CHECK(slot BETWEEN 1 AND 8),
 session_id @schema@.scope_id NOT NULL,
 family_id @schema@.scope_id NOT NULL,
 user_id @schema@.scope_id NOT NULL,
 PRIMARY KEY(tenant_id,container_id,slot),
 UNIQUE(tenant_id,session_id),
 UNIQUE(tenant_id,container_id,user_id),
 UNIQUE(tenant_id,container_id,family_id),
 UNIQUE(tenant_id,container_id,session_id),
 FOREIGN KEY(tenant_id,container_id) REFERENCES @schema@.session_account_sets(tenant_id,container_id) ON DELETE CASCADE
);
ALTER TABLE @schema@.session_account_sets
 ADD CONSTRAINT session_account_sets_active_member
 FOREIGN KEY(tenant_id,container_id,active_session_id)
 REFERENCES @schema@.session_account_members(tenant_id,container_id,session_id)
 DEFERRABLE INITIALLY DEFERRED;
CREATE INDEX session_account_set_expiry_order ON @schema@.session_account_sets(expires_at,tenant_id,container_id);
`
