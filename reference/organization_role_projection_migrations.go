package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func organizationProviderRolesMigrationHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: "identity_organization_provider_roles", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.ProviderRoleGrantMigrationSource{Version: 1}, migrationGuard{
		version: 1, schema: "organization", tables: []string{"provider_role_sources", "provider_role_grants"},
	}); err != nil {
		return migrationHistory{}, err
	}
	if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 2}, migrationGuard{
		version: 2, schema: "organization", functions: []string{"project_provider_role_source", "invalidate_provider_role_source_policy"},
	}); err != nil {
		return migrationHistory{}, err
	}
	return history, nil
}

func appendOrganizationProviderRolesHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_organization_provider_roles" }) {
		return catalog, nil
	}
	history, err := organizationProviderRolesMigrationHistory(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}

func (s StoreSet) organizationRoleProjectionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.organization == nil || !f.organization.roleProjection {
		return catalog, nil
	}
	catalog, err := organizationCredentialAuthorityMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	return appendOrganizationProviderRolesHistory(ctx, catalog)
}

func (s StoreSet) requireOrganizationRoleProjectionMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"organization/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	history, err := organizationProviderRolesMigrationHistory(ctx)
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
