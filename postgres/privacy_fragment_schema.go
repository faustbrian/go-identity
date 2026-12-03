package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PrivacyExportFragmentMigrationSource appends the encrypted staged-fragment
// store after PrivacyExportJobMigrationSource. It installs no worker or route.
// Version must follow all versions in Base. No destructive down is provided.
type PrivacyExportFragmentMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = PrivacyExportFragmentMigrationSource{}

// Load retains immutable Base history and appends the forward-only storage.
func (s PrivacyExportFragmentMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "privacy_fragment_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, identity.InvalidInputError{Field: "privacy_fragment_migration"}
	}
	for _, m := range history {
		if m.Version() >= s.Version {
			return nil, identity.InvalidInputError{Field: "privacy_fragment_migration"}
		}
	}
	next, err := migrations.NewMigration(s.Version, "identity_privacy_export_fragments", migrations.TransactionModeDefault, privacyExportFragmentSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), next), nil
}

// The parent follows the owner captures inside the same transaction. The
// deferred FK permits that order but prohibits an orphan at transaction commit.
// Ordinal zero is authenticated metadata; subsequent rows are ordered chunks.
const privacyExportFragmentSQL = `CREATE TABLE identity.privacy_export_fragments (
 tenant_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 export_id text COLLATE "C" NOT NULL,
 contributor_id text COLLATE "C" NOT NULL CHECK(octet_length(contributor_id) BETWEEN 1 AND 64),
 ordinal integer NOT NULL CHECK(ordinal BETWEEN 0 AND 2048),
 envelope bytea NOT NULL CHECK(octet_length(envelope) BETWEEN 1 AND 1048576),
 PRIMARY KEY(tenant_id,user_id,export_id,contributor_id,ordinal),
 FOREIGN KEY(tenant_id,user_id,export_id) REFERENCES identity.privacy_export_jobs(tenant_id,user_id,export_id)
  ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);`
