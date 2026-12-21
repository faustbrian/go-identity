package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func organizationTeamFieldsMigrationHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: "identity_organization_team_fields", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.TeamFieldsMigrationSource{Version: 1}, migrationGuard{version: 1, schema: "organization", tables: []string{"team_field_profiles", "team_field_values"}}); err != nil {
		return migrationHistory{}, err
	}
	return history, nil
}

func (s StoreSet) organizationTeamFieldsMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.organization == nil || s.state.features.organization.teamFieldsProfile == (organization.TeamFieldsProfile{}) {
		return catalog, nil
	}
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_organization_team_fields" }) {
		return catalog, nil
	}
	history, err := organizationTeamFieldsMigrationHistory(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}

func (s StoreSet) requireOrganizationTeamFieldsMigrations(ctx context.Context) error {
	if s.state.features == nil || s.state.features.organization == nil || s.state.features.organization.teamFieldsProfile == (organization.TeamFieldsProfile{}) {
		return nil
	}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"organization/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	history, err := organizationTeamFieldsMigrationHistory(ctx)
	if err != nil {
		return err
	}
	present, err := readinessSchemaPresent(ctx, s.state, []migrationHistory{history})
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
