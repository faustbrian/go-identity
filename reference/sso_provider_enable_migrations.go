package reference

import (
	"context"
	"slices"

	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func (s StoreSet) ssoProviderEnableMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.ssoProviderEnable == nil {
		return catalog, nil
	}
	catalog, err := organizationCredentialAuthorityMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_organization_domains" }) {
		domains, err := organizationDomainsMigrationHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, domains)
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc" }) {
		// Static enablement needs only the already owned provider, update,
		// credential and enable-receipt migrations, not browser sign-in.
		providers, err := enterpriseProviderMigrationHistory(ctx, false, false)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, providers)
	}
	if s.state.features.ssoProviderEnable.scope.Protocol == "oauth2" && !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2" }) {
		// Keep the installed protocol prefix shared with metadata updates;
		// later sign-in may append its unchanged login-only suffix.
		protocol := migrationHistory{namespace: "identity_enterprise_oauth2", owners: map[migrations.Version]ModuleID{}}
		if err := appendEnterpriseMigration(ctx, &protocol, "sso/postgres", ssopg.ProviderProtocolMigrationSource{Version: 1, ValidationVersion: 2},
			migrationGuard{version: 1, schema: "sso_providers", columns: []string{"providers.protocol"}, constraints: []string{"providers.sso_providers_protocol_check"}}); err != nil {
			return nil, err
		}
		catalog = append(catalog, protocol)
	}
	return catalog, nil
}
