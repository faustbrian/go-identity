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
	catalog, err = appendSSORegistrationOAuthProtocolHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if s.state.features.ssoProviderDisable.scope.Protocol != "saml" {
		return catalog, nil
	}

	// SAML login custody replaces the exact OAuth2 predecessor checks. Keep
	// their original namespace/versions without selecting token-vault history.
	oauth := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2" })
	if !slices.ContainsFunc(catalog[oauth].history, func(m migrations.Migration) bool { return m.Version() == 3 }) {
		if err := appendEnterpriseMigration(ctx, &catalog[oauth], "sso/postgres", ssopg.LoginTransactionProtocolMigrationSource{Version: 3, ValidationVersion: 4}, migrationGuard{
			version: 3, schema: "sso_providers", constraints: []string{"login_transactions.login_transactions_protocol_check"}, constraintValue: "oauth2",
		}); err != nil {
			return nil, err
		}
	}
	catalog, err = appendSSOSAMLProviderProtocolHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	saml := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_saml" })
	if !slices.ContainsFunc(catalog[saml].history, func(m migrations.Migration) bool { return m.Version() == 3 }) {
		if err := appendEnterpriseMigration(ctx, &catalog[saml], "sso/postgres", ssopg.LoginTransactionSAMLProtocolMigrationSource{Version: 3, ValidationVersion: 4}, migrationGuard{
			version: 3, schema: "sso_providers", constraints: []string{"login_transactions.login_transactions_saml_lifetime_check"},
		}); err != nil {
			return nil, err
		}
	}
	return catalog, nil
}
