package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// First-password material uses the permanent native password history already
// shared by signup/signin/reset. It introduces no SQL, new ledger or session
// purpose, and never requires selecting one of those other runtime workflows.
func (s StoreSet) firstPasswordMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state == nil || s.state.features == nil || s.state.features.firstPassword == nil && s.state.features.oauthFirstPassword == nil {
		return catalog, nil
	}
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_password" }) {
		return catalog, nil
	}
	selected, err := firstPasswordMaterialHistory(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, selected), nil
}

func firstPasswordMaterialHistory(ctx context.Context) (migrationHistory, error) {
	steps, err := (passwordpg.MigrationSource{}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	selected := migrationHistory{namespace: "identity_password", history: steps, owners: make(map[migrations.Version]ModuleID), guards: []migrationGuard{{version: 1, schema: "identity_password", tables: []string{"credentials"}}}}
	for _, step := range steps {
		selected.owners[step.Version()] = "identity/password/postgres"
	}
	return selected, nil
}

func (s StoreSet) requireFirstPasswordMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/password/postgres", "identity/mfa/postgres", "identity/otp/postgres", "identity/risk/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 4 {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	material, err := firstPasswordMaterialHistory(ctx)
	if err != nil {
		return err
	}
	selected, err := emailOTPFactorMigrationCatalog(ctx, []migrationHistory{material})
	if err != nil {
		return err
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
