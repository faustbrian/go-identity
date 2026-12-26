package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ReauthenticationMigrationSource extends the existing RP schema for an
// explicitly selected authenticated reauthentication flow. Install it after
// MigrationSource, using the composition's existing migration history, before
// enabling the new native writer. Allocate two permanent ordered versions and
// commit each migration separately: expansion never scans retained transactions
// under its exclusive metadata lock; validation runs in the later transaction.
// Existing signin/link writers and rows remain compatible. Signed records are
// output only; the kernel journal and capability store remain the sole owners
// of exchange, recovery and one-use custody. No backfill or downgrade is provided.
type ReauthenticationMigrationSource struct {
	Schema            string
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ReauthenticationMigrationSource{}

// Load returns both forward-only steps without I/O. Use the existing migrations
// runner so the expansion transaction ends before validation acquires its lock.
func (s ReauthenticationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_reauthentication_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	schema := rpQuotedSchema(s.Schema)
	expandSQL := strings.ReplaceAll(reauthenticationSchemaSQL, "@schema@", schema)
	expand, err := migrations.NewMigration(s.Version, "identity_oauth_reauthentication", migrations.TransactionModeDefault, expandSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validateSQL := strings.ReplaceAll(reauthenticationValidateSQL, "@schema@", schema)
	validate, err := migrations.NewMigration(s.ValidationVersion, "identity_oauth_reauthentication_validate", migrations.TransactionModeDefault, validateSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expand, validate}, nil
}

// PostgreSQL allocates these names from the original MigrationSource's inline
// operation constraint and ordered table checks. Missing predecessor constraints
// fail installation; no similarly named application table is adopted. The old
// guards imply the expanded guards, so NOT VALID preserves retained rows without
// scanning them while the adding lock is held, and still checks every new write.
const reauthenticationSchemaSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.transactions
 DROP CONSTRAINT transactions_operation_check,
 DROP CONSTRAINT transactions_check1,
 ADD CONSTRAINT transactions_operation_check
 CHECK(operation IN('identity.account.link-start','identity.oauth.signin-start','identity.oauth.reauthentication-start')) NOT VALID,
 ADD CONSTRAINT transactions_check1 CHECK(
 (operation IN('identity.account.link-start','identity.oauth.reauthentication-start') AND user_id IS NOT NULL AND preauth_id IS NULL AND session_id IS NOT NULL AND session_version IS NOT NULL)
 OR (operation='identity.oauth.signin-start' AND user_id IS NULL AND preauth_id IS NOT NULL AND session_id IS NULL AND session_version IS NULL)) NOT VALID;
CREATE TABLE @schema@.reauthentication_records(
 proof_id text COLLATE "C" PRIMARY KEY CHECK(proof_id ~ '^[A-Za-z0-9_-]{22}$'),
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 purpose text COLLATE "C" NOT NULL CHECK(purpose='identity.oauth.reauthenticate'),
 record bytea NOT NULL CHECK(octet_length(record) BETWEEN 1 AND 32768),
 UNIQUE(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id)
);
`

const reauthenticationValidateSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.transactions
 VALIDATE CONSTRAINT transactions_operation_check,
 VALIDATE CONSTRAINT transactions_check1;`
