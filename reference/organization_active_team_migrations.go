package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func (s StoreSet) teamSelectionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.organization == nil || f.organization.teamSelectionSessions == nil {
		return catalog, nil
	}
	schema := f.organization.teamSelectionSchema
	if schema == "" {
		return nil, identity.InvalidInputError{Field: "reference_team_selection_migrations"}
	}
	steps, err := (sessionpg.TeamSelectionMigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_session_team_selection", history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"},
		guards: []migrationGuard{{version: 1, schema: schema, tables: []string{"team_selections"}}},
	}), nil
}
