package reference

import (
	"context"
	"maps"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const oauthSelectedMaximumAgeMigrationVersion migrations.Version = 1701

// Reuse the selected counted-preparation history and upstream-owned terminal
// suffix. Ordinary graphs retain exactly their installed history and checksums;
// enabling selected age appends neither a new journal nor a migration owner.
func oauthSelectedMaximumAgeMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	index := slices.IndexFunc(catalog, func(h migrationHistory) bool {
		return slices.ContainsFunc(h.history, func(step migrations.Migration) bool {
			return step.Name() == "identity_command_preparation_counters" && h.owners[step.Version()] == "identity/postgres"
		})
	})
	if index < 0 {
		return nil, identity.InvalidInputError{Field: "reference_oauth_selected_age_migrations"}
	}
	prefix := catalog[index]
	history, err := (kernel.OAuthReauthenticationMigrationSource{Base: fixedMigrationSource(prefix.history), Version: oauthSelectedMaximumAgeMigrationVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	result := slices.Clone(catalog)
	result[index].history = history
	result[index].owners = maps.Clone(prefix.owners)
	result[index].owners[oauthSelectedMaximumAgeMigrationVersion] = "identity/postgres"
	result[index].guards = append(slices.Clone(prefix.guards), migrationGuard{version: oauthSelectedMaximumAgeMigrationVersion, schema: "identity", constraints: []string{"commands.identity_command_terminal_shape"}, constraintValue: "'reauthentication-required'"})
	return result, nil
}
