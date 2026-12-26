package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// LogoutMigrationSource adds one-time encrypted RP-Initiated Logout custody
// for identity/oauth to the existing RP schema. Apply after MigrationSource and
// the native identity command migrations on the same primary, before
// installing logout writers. Version is a caller-selected unused positive
// history version after those prerequisites; this source owns no runner or
// transaction lifetime.
//
// Installation creates an empty table and leaves existing transaction and
// command history unchanged. Lock acquisition is bounded. Code rollback
// retains custody; no destructive down SQL is provided.
type LogoutMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = LogoutMigrationSource{}

// Load returns additive history without IO. An invalid schema or version, a
// nil context or cancellation return no partial history.
func (s LogoutMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_logout_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(logoutTransactionSchema, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	migration, err := migrations.NewMigration(s.Version, "identity_oauth_logout_transactions", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{migration}, nil
}

// The logout state shares the RP transactions' ten-minute lifetime. Only a
// private keyed digest is searchable; provider, endpoint, session and redirect
// remain in the opaque binding envelope. The callback origin is kept in clear
// so the one-time consumption binds it: a state presented on another origin
// matches no row and is not burned. A native command may start or complete
// only one transaction.
const logoutTransactionSchema = `SET LOCAL lock_timeout='2s';
CREATE TABLE @schema@.logout_transactions(
 tenant_id identity.directory_id NOT NULL,
 state_key_version bigint NOT NULL CHECK(state_key_version BETWEEN 1 AND 4294967295),
 state_digest bytea NOT NULL CHECK(octet_length(state_digest)=32 AND state_digest<>decode(repeat('00',32),'hex')),
 start_command_id bytea NOT NULL CHECK(octet_length(start_command_id)=16),
 start_purpose text COLLATE "C" NOT NULL DEFAULT 'identity.oauth.logout-start' CHECK(start_purpose='identity.oauth.logout-start'),
 callback_origin text COLLATE "C" NOT NULL CHECK(octet_length(callback_origin) BETWEEN 1 AND 1024),
 issued_at timestamptz NOT NULL CHECK(isfinite(issued_at)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 binding_envelope bytea NOT NULL CHECK(octet_length(binding_envelope) BETWEEN 1 AND 65536),
 completed_at timestamptz CHECK(completed_at IS NULL OR (isfinite(completed_at) AND completed_at>=issued_at)),
 completion_command_id bytea CHECK(completion_command_id IS NULL OR octet_length(completion_command_id)=16),
 completion_purpose text COLLATE "C" NOT NULL DEFAULT 'identity.oauth.logout-complete' CHECK(completion_purpose='identity.oauth.logout-complete'),
 completion_kind text COLLATE "C" CHECK(completion_kind IS NULL OR completion_kind IN ('provider_complete','provider_error','timeout')),
 PRIMARY KEY(tenant_id,state_key_version,state_digest),
 UNIQUE(tenant_id,start_command_id),
 UNIQUE(tenant_id,completion_command_id),
 FOREIGN KEY(start_command_id,tenant_id,start_purpose) REFERENCES identity.commands(command_id,tenant_id,purpose),
 FOREIGN KEY(completion_command_id,tenant_id,completion_purpose) REFERENCES identity.commands(command_id,tenant_id,purpose) MATCH SIMPLE,
 CHECK(issued_at>='1970-01-01T00:00:01Z' AND expires_at>issued_at AND expires_at<=issued_at+interval '10 minutes'),
 CHECK(completion_command_id IS NULL OR completion_command_id<>start_command_id),
 CHECK((completed_at IS NULL AND completion_command_id IS NULL AND completion_kind IS NULL)
  OR (completed_at IS NOT NULL AND completion_command_id IS NOT NULL AND completion_kind IS NOT NULL))
);`
