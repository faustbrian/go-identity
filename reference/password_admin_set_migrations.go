package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Select only the reviewed native forward expansions. Independent permanent
// ledgers avoid inserting behind an installed optional predecessor. Existing
// constraint bytes are retained; each native ALTER uses a one-second lock
// timeout and NOT VALID, with no row rewrite, scan or backfill.
func (s StoreSet) adminPasswordSetMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.adminPasswordSet == nil {
		return catalog, nil
	}
	if ctx == nil || len(catalog) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_admin_password_set_migrations"}
	}
	kernelHistory, err := (kernel.AdminPasswordSetMigrationSource{Base: fixedMigrationSource(catalog[0].history), Version: 10000}).Load(ctx)
	if err != nil {
		return nil, err
	}
	materialHistory, err := (passwordpg.AdminPasswordSetMigrationSource{Base: passwordpg.MigrationSource{}, Version: 10000}).Load(ctx)
	if err != nil {
		return nil, err
	}
	schema := s.state.features.adminPasswordSet.schema
	sessionHistory, err := (sessionpg.AdminPasswordSetMigrationSource{Schema: schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	for _, item := range []struct {
		namespace string
		owner     ModuleID
		step      migrations.Migration
		guard     migrationGuard
	}{
		{"identity_admin_password_kernel", "identity/postgres", kernelHistory[len(kernelHistory)-1], migrationGuard{version: 10000, schema: "identity", constraints: []string{"credential_replacements.credential_replacements_operation_check"}, constraintValue: "identity.admin.user-password-set"}},
		{"identity_admin_password_material", "identity/password/postgres", materialHistory[len(materialHistory)-1], migrationGuard{version: 10000, schema: "identity_password", constraints: []string{"replacements.replacements_purpose_check"}, constraintValue: "identity.admin.user-password-set"}},
		{"identity_admin_password_session", "identity/session/postgres", sessionHistory[0], migrationGuard{version: 1, schema: schema, tables: []string{"admin_password_sets"}}},
	} {
		catalog = append(catalog, migrationHistory{namespace: item.namespace, history: []migrations.Migration{item.step}, owners: map[migrations.Version]ModuleID{item.step.Version(): item.owner}, guards: []migrationGuard{item.guard}})
	}
	return catalog, nil
}

func (s StoreSet) requireAdminPasswordSetMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/postgres", "identity/password/postgres", "identity/session/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 3 {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	var selected []migrationHistory
	for _, history := range catalog {
		if history.namespace == "identity_admin_password_kernel" || history.namespace == "identity_admin_password_material" || history.namespace == "identity_admin_password_session" {
			selected = append(selected, history)
		}
	}
	if len(selected) != 3 {
		return identity.UnavailableError{}
	}
	present, err := readinessSchemaPresent(ctx, s.state, selected)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
