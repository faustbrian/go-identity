package reference

import (
	"context"

	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func apiKeyQuotaReductionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	// Existing explicit Reference quota compositions permanently allocated 7101
	// in this independent namespace. Reuse that history, never insert a new prefix.
	const version migrations.Version = 7101
	steps, err := (apikeypg.QuotaMigrationSource{Version: version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_api_key_quotas", history: steps, owners: map[migrations.Version]ModuleID{version: "identity/apikey/postgres"}, guards: []migrationGuard{{version: version, schema: "identity_api_keys", tables: []string{"quotas"}}}}), nil
}
