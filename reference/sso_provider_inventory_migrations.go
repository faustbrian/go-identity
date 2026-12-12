package reference

import (
	"context"
	"slices"

	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func (s StoreSet) ssoProviderInventoryMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.ssoProviderInventory == nil {
		return catalog, nil
	}
	catalog, err := organizationCredentialAuthorityMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc" }) {
		providers, err := enterpriseProviderMigrationHistory(ctx, false, false)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, providers)
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2" }) {
		protocol := migrationHistory{namespace: "identity_enterprise_oauth2", owners: map[migrations.Version]ModuleID{}}
		if err := appendEnterpriseMigration(ctx, &protocol, "sso/postgres", ssopg.ProviderProtocolMigrationSource{Version: 1, ValidationVersion: 2},
			migrationGuard{version: 1, schema: "sso_providers", columns: []string{"providers.protocol"}, constraints: []string{"providers.sso_providers_protocol_check"}}); err != nil {
			return nil, err
		}
		catalog = append(catalog, protocol)
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_sso_enforcement" }) {
		// Reuse the installed enforcement prefix without initializing a row.
		// Only a real native registration/governance transition supplies policy.
		enforcement := migrationHistory{namespace: "identity_sso_enforcement", owners: map[migrations.Version]ModuleID{}}
		if err := appendEnterpriseMigration(ctx, &enforcement, "sso/postgres", ssopg.ProviderEnforcementMigrationSource{Version: 1},
			migrationGuard{version: 1, schema: "sso_providers", tables: []string{"enforcement_policies"}}); err != nil {
			return nil, err
		}
		catalog = append(catalog, enforcement)
	}
	return catalog, nil
}
