package reference

import (
	"context"

	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func apiKeyDeletionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	const version migrations.Version = 7301
	steps, err := (apikeypg.DeletionMigrationSource{Version: version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_api_key_user_deletion", history: steps, owners: map[migrations.Version]ModuleID{version: "identity/apikey/postgres"}, guards: []migrationGuard{{version: version, schema: "identity_api_keys", tables: []string{"deletion_checkpoints"}}}}), nil
}
