package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UnlinkRevocationMigrationSource installs detached, command-scoped ciphertext
// custody after the token-vault and identity command histories. The existing
// social_provider.unlinked.v1 outbox event is the sole scheduler; this table
// supplies no queue, account authority or retry permission. Load performs no IO.
type UnlinkRevocationMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UnlinkRevocationMigrationSource{}

// Load returns one forward-only migration in the caller's OAuth namespace.
func (s UnlinkRevocationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_unlink_revocation_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(unlinkRevocationSchema, "@schema@", rpQuotedSchema(s.Schema))
	m, err := migrations.NewMigration(s.Version, "identity_oauth_unlink_revocations", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

// There is deliberately no account FK: the same transaction deletes that
// account. Original envelope metadata is retained verbatim for AAD verification,
// never rewritten to the unlink successor. Five minutes is a custody bound,
// not a token lifetime or a promise to retry an uncertain provider invocation.
const unlinkRevocationSchema = `SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.unlink_revocations(
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 account_id identity.directory_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 operation_id text COLLATE "C" GENERATED ALWAYS AS ('identity.account.unlink'::text) STORED,
 previous_version identity.version NOT NULL,
 result_version identity.version NOT NULL CHECK(result_version=previous_version+1),
 provider_id text COLLATE "C" NOT NULL,
 issuer text COLLATE "C" NOT NULL,
 client_id text COLLATE "C" NOT NULL,
 configuration_version identity.version NOT NULL,
 account_version identity.version NOT NULL CHECK(account_version=previous_version),
 social_link_version identity.version NOT NULL,
 version identity.version NOT NULL,
 social_connection_version identity.version NOT NULL,
 requested_scopes text[] NOT NULL,
 granted_scopes text[] NOT NULL,
 scope_reported boolean NOT NULL,
 received_at_seconds bigint NOT NULL,
 received_at_nanoseconds integer NOT NULL,
 access_expires_at_seconds bigint,
 access_expires_at_nanoseconds integer,
 token_ciphertext bytea CHECK(octet_length(token_ciphertext) BETWEEN 1 AND 65536),
 configuration_digest bytea NOT NULL CHECK(octet_length(configuration_digest)=32),
 state text COLLATE "C" NOT NULL CHECK(state IN ('pending','invoking','acknowledged','refused','unknown','not_sent')),
 staged_at timestamptz NOT NULL CHECK(isfinite(staged_at)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 invocation_id bytea CHECK(octet_length(invocation_id)=16),
 invocation_until timestamptz CHECK(isfinite(invocation_until)),
 settled_at timestamptz CHECK(isfinite(settled_at)),
 PRIMARY KEY(tenant_id,command_id),
 FOREIGN KEY(tenant_id,operation_id,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 CHECK(expires_at>staged_at AND expires_at<=staged_at+interval '5 minutes'),
 CHECK((access_expires_at_seconds IS NULL)=(access_expires_at_nanoseconds IS NULL)),
 CHECK((state='pending' AND token_ciphertext IS NOT NULL AND invocation_id IS NULL AND invocation_until IS NULL AND settled_at IS NULL)
  OR (state='invoking' AND token_ciphertext IS NOT NULL AND invocation_id IS NOT NULL AND invocation_until>staged_at AND invocation_until<=expires_at AND settled_at IS NULL)
  OR (state IN ('acknowledged','refused','unknown') AND token_ciphertext IS NULL AND invocation_id IS NOT NULL AND invocation_until IS NOT NULL AND settled_at>=staged_at)
  OR (state='not_sent' AND token_ciphertext IS NULL AND settled_at>=staged_at))
);
CREATE INDEX unlink_revocations_expiry ON @schema@.unlink_revocations
 (tenant_id,least(expires_at,coalesce(invocation_until,expires_at)),command_id)
 WHERE token_ciphertext IS NOT NULL;
`
