package reference

import (
	"context"
	"slices"

	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func (s StoreSet) ssoProviderDisableMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.ssoProviderDisable == nil {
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
	providers := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc" })
	if providers == -1 {
		prefix, err := enterpriseProviderMigrationHistory(ctx, false, false)
		if err != nil {
			return nil, err
		}
		providers = len(catalog)
		catalog = append(catalog, prefix)
	}
	history := &catalog[providers]
	if !slices.ContainsFunc(history.history, func(m migrations.Migration) bool { return m.Version() == 5 }) {
		// Native disable records the predecessor login disposition in
		// existing version 5, without selecting the login token vault.
		if err := appendEnterpriseMigration(ctx, history, "sso/postgres", ssopg.LoginTransactionMigrationSource{Version: 5}, migrationGuard{
			version: 5, schema: "sso_providers", tables: []string{"login_transactions", "provider_login_dispositions"},
		}); err != nil {
			return nil, err
		}
	}
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2" }) {
		return catalog, nil
	}
	protocol := migrationHistory{namespace: "identity_enterprise_oauth2", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &protocol, "sso/postgres", ssopg.ProviderProtocolMigrationSource{Version: 1, ValidationVersion: 2},
		migrationGuard{version: 1, schema: "sso_providers", columns: []string{"providers.protocol"}, constraints: []string{"providers.sso_providers_protocol_check"}}); err != nil {
		return nil, err
	}
	return append(catalog, protocol), nil
}
