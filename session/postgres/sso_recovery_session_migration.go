package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// SSORecoverySessionMigrationSource installs opt-in recovery-only storage after
// the base session schema. Version is a permanent caller-allocated 1..MaxInt64
// slot in the sole migration history. Install before selecting the new storage
// helpers; ordinary session tables, projections and existing rows are unchanged.
// This creates only a new table and its unique indexes, without scanning or
// locking existing session rows. No backfill or destructive down is supplied;
// reverting consumers leaves the retained original recovery records intact.
type SSORecoverySessionMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = SSORecoverySessionMigrationSource{}

// Load returns one independently owned forward-only transactional migration
// without IO. Invalid configuration and nil context deny; cancellation remains
// observable. Existing unmanaged objects fail instead of being adopted.
func (s SSORecoverySessionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_sso_recovery_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(ssoRecoverySessionSchemaSQL, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	step, err := migrations.NewMigration(s.Version, "identity_session_sso_recovery", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

// Original instants use the native fixed-width nanosecond domain, not rounded
// timestamptz. The private bytea projection retains complete canonical state;
// uniqueness retains original custody even after its time window has expired.
const ssoRecoverySessionSchemaSQL = `CREATE TABLE @schema@.sso_recovery_sessions(
 tenant_id @schema@.scope_id NOT NULL,
 session_id text COLLATE "C" NOT NULL CHECK(session_id ~ '^[A-Za-z0-9_-]{22}$'),
 organization_id @schema@.scope_id NOT NULL,
 recipient_id @schema@.scope_id NOT NULL,
 consume_command_id text COLLATE "C" NOT NULL CHECK(consume_command_id ~ '^[A-Za-z0-9_-]{22}$'),
 preauth_id text COLLATE "C" NOT NULL CHECK(preauth_id ~ '^[A-Za-z0-9_-]{22}$'),
 capability_id @schema@.scope_id NOT NULL,
 origin text COLLATE "C" NOT NULL CHECK(octet_length(origin) BETWEEN 1 AND 2048),
 audience @schema@.scope_id NOT NULL,
 policy_version @schema@.version NOT NULL CHECK(policy_version<18446744073709551615),
 issued_at @schema@.instant NOT NULL,
 expires_at @schema@.instant NOT NULL,
 preauth_expires_at @schema@.instant NOT NULL,
 capability_expires_at @schema@.instant NOT NULL,
 digest_version bigint NOT NULL CHECK(digest_version BETWEEN 1 AND 4294967295),
 digest bytea NOT NULL CHECK(octet_length(digest)=32 AND digest<>decode(repeat('00',32),'hex')),
 record bytea NOT NULL CHECK(octet_length(record) BETWEEN 1 AND 8192),
 PRIMARY KEY(tenant_id,session_id),
 UNIQUE(tenant_id,consume_command_id),
 UNIQUE(tenant_id,preauth_id),
 UNIQUE(tenant_id,capability_id),
 UNIQUE(tenant_id,digest_version,digest),
 CHECK(issued_at<expires_at AND expires_at<=preauth_expires_at AND expires_at<=capability_expires_at)
);
`
