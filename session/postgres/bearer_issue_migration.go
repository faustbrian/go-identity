package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// BearerAliasMigrationSource adds opt-in bearer credentials without changing
// existing session rows or migration checksums. Install after the base session
// and kernel histories, before selecting NewBearerIssuer or NewBearerSessionService.
// Version is a permanently allocated positive version in the single history.
// No backfill or destructive down migration is provided. Reverting the code
// leaves aliases dormant; the existing browser readers never consult this table.
type BearerAliasMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// Load returns additive immutable SQL, without I/O. The new table's indexes
// are built while empty; short lock_timeout bounds referenced-table DDL waits.
func (s BearerAliasMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_bearer_alias_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(bearerAliasSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_session_bearer_aliases", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

// #nosec G101 -- migration or guard SQL, not a credential.
const bearerAliasSchemaSQL = `SET LOCAL lock_timeout='5s';
LOCK TABLE @schema@.sessions IN SHARE ROW EXCLUSIVE MODE;
CREATE TABLE @schema@.bearer_aliases(
 tenant_id @schema@.scope_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose='identity.session.bearer-issue'),
 lookup_commitment bytea NOT NULL CHECK(octet_length(lookup_commitment)=32),
 issued_at timestamptz NOT NULL CHECK(isfinite(issued_at)),
 effect_digest bytea NOT NULL CHECK(octet_length(effect_digest)=32),
 PRIMARY KEY(tenant_id,command_id),
 FOREIGN KEY(command_id,tenant_id,purpose) REFERENCES identity.commands(command_id,tenant_id,purpose)
);
CREATE TABLE @schema@.bearer_alias_payloads(
 tenant_id @schema@.scope_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 user_id @schema@.scope_id NOT NULL,
 source_session_id @schema@.scope_id NOT NULL,
 source_version @schema@.version NOT NULL,
 audience text COLLATE "C" NOT NULL CHECK(length(audience) BETWEEN 1 AND 256 AND audience ~ '^[!-~]+$'),
 digest_version bigint NOT NULL CHECK(digest_version BETWEEN 1 AND 4294967295),
 digest bytea NOT NULL CHECK(octet_length(digest)=32 AND digest<>decode(repeat('00',32),'hex')),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 PRIMARY KEY(tenant_id,command_id),
 UNIQUE(tenant_id,digest_version,digest),
 FOREIGN KEY(tenant_id,command_id) REFERENCES @schema@.bearer_aliases(tenant_id,command_id)
);
CREATE INDEX bearer_alias_payload_owner_expiry ON @schema@.bearer_alias_payloads(tenant_id,user_id,expires_at,command_id);`
