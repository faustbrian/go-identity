package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OAuthAccountPrivacyExportMigrationSource appends the non-unique covering
// association index required by NewOAuthAccountPrivacyExportContributor. Base
// must include AccountMigrationSource and Version must exceed every Base
// version. Existing account/credential rows and all installed migration bytes
// remain unchanged; this neither qualifies history nor creates export authority.
// Apply the index before enabling the contributor in the owning composition.
//
// Its one CREATE INDEX CONCURRENTLY statement uses TransactionModeNone through
// the native migrations Runner, not an atomic schema transaction. Ordinary
// reads and writes remain available; the build consumes index storage/I/O and
// can wait for older transactions, bounded by the caller's migration context.
// A failed/cancelled build requires explicit recovery: inspect pg_index.indisvalid
// and drop an invalid index concurrently before retrying. No IF NOT EXISTS
// silently treats an invalid index as applied. Reverting code may leave the
// additive index in place; no destructive down migration is provided.
type OAuthAccountPrivacyExportMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

var _ migrations.Source = OAuthAccountPrivacyExportMigrationSource{}

// Load returns independent forward-only history without I/O. Invalid
// composition, unavailable Base history or cancellation returns no partial list.
func (s OAuthAccountPrivacyExportMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "privacy_oauth_account_export_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, identity.InvalidInputError{Field: "privacy_oauth_account_export_migration"}
	}
	var accounts bool
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, identity.InvalidInputError{Field: "privacy_oauth_account_export_migration"}
		}
		accounts = accounts || migration.Name() == "identity_provider_accounts" && migration.UpSQL() == accountSchemaSQL
	}
	if !accounts {
		return nil, identity.InvalidInputError{Field: "privacy_oauth_account_export_migration"}
	}
	forward, err := migrations.NewMigration(s.Version, "identity_privacy_oauth_account_export_index", migrations.TransactionModeNone, privacyOAuthAccountExportIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), forward), nil
}

const privacyOAuthAccountExportIndexSQL = `CREATE INDEX CONCURRENTLY identity_account_credentials_export_account ON identity.account_credentials(tenant_id,user_id,account_id,credential_id);`
