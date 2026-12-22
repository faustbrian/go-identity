package reference

import (
	"context"

	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// apiKeyRevisionMigrationCatalog adds the retained-revision table as its own
// history, so selecting the profile later never inserts below another suffix.
func apiKeyRevisionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	steps, err := (apikeypg.RevisionMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_api_key_retained_revision", history: steps, owners: map[migrations.Version]ModuleID{1: "identity/apikey/postgres"}, guards: []migrationGuard{{version: 1, schema: "identity_api_keys", tables: []string{"retained_revision"}}}}), nil
}
