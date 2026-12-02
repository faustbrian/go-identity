package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// DirectoryUserImportMigrationSource appends optional source-versioned canonical
// user bindings. Base must include MigrationSource; Version must exceed every
// base version and fit signed SQL migration storage. Apply it through the
// existing migration Runner before enabling directory-user imports. Historical
// migrations and users are unchanged; no backfill or destructive down is supplied.
// This schema grants no import authority and performs no lifecycle transitions.
type DirectoryUserImportMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load returns independently owned, forward-only history without database I/O.
// Nil context/base, empty history and invalid versions return no migrations;
// cancellation and base-source errors are preserved.
func (s DirectoryUserImportMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "directory_user_import_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, identity.InvalidInputError{Field: "directory_user_import_migration"}
	}
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, identity.InvalidInputError{Field: "directory_user_import_migration"}
		}
	}
	forward, err := migrations.NewMigration(s.Version, "identity_directory_user_imports", migrations.TransactionModeDefault, directoryUserImportSchemaSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), forward), nil
}

// The shared-issuer import contract retains present (1) and terminal tombstone
// (2) bindings independently of the user's status. The new table is empty, so
// its constraints require no historical scan. Creating its owner FK briefly
// locks users; the local timeout bounds that wait without changing later runs.
const directoryUserImportSchemaSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE identity.directory_user_imports (
 tenant_id identity.directory_id NOT NULL,
 source_id identity.directory_id NOT NULL,
 external_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 source_version identity.version NOT NULL,
 source_state smallint NOT NULL CHECK (source_state IN (1,2)),
 PRIMARY KEY(tenant_id,source_id,external_id),
 UNIQUE(tenant_id,user_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id)
);
`

var _ migrations.Source = DirectoryUserImportMigrationSource{}
