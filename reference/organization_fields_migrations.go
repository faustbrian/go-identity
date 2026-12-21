package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func organizationFieldsMigrationHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: "identity_organization_fields", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.OrganizationFieldsMigrationSource{Version: 1}, migrationGuard{version: 1, schema: "organization", tables: []string{"field_profiles", "field_values"}}); err != nil {
		return migrationHistory{}, err
	}
	return history, nil
}

func (s StoreSet) organizationFieldsMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.organization == nil || s.state.features.organization.fieldsProfile == (organization.OrganizationFieldsProfile{}) {
		return catalog, nil
	}
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_organization_fields" }) {
		return catalog, nil
	}
	history, err := organizationFieldsMigrationHistory(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}

func (s StoreSet) requireOrganizationFieldsMigrations(ctx context.Context) error {
	if s.state.features == nil || s.state.features.organization == nil || s.state.features.organization.fieldsProfile == (organization.OrganizationFieldsProfile{}) {
		return nil
	}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"organization/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	history, err := organizationFieldsMigrationHistory(ctx)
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
