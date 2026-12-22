package reference

import (
	"context"
	"slices"

	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func (s StoreSet) ssoProviderUpdateMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.ssoProviderUpdate == nil {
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
	catalog, err = ssoProviderOAuth2MigrationCatalog(ctx, catalog)
	if err != nil || s.state.features.ssoProviderUpdate.scope.SAMLTrustedOrigin == "" {
		return catalog, err
	}
	return appendSSOSAMLProviderProtocolHistory(ctx, catalog)
}

func ssoProviderOAuth2MigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2" }) {
		return catalog, nil
	}
	// OAuth2 updates need only the exact existing protocol prefix. Keeping its
	// installed identity lets later OAuth2 sign-in append unchanged versions 3..6.
	protocol := migrationHistory{namespace: "identity_enterprise_oauth2", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &protocol, "sso/postgres", ssopg.ProviderProtocolMigrationSource{Version: 1, ValidationVersion: 2},
		migrationGuard{version: 1, schema: "sso_providers", columns: []string{"providers.protocol"}, constraints: []string{"providers.sso_providers_protocol_check"}}); err != nil {
		return nil, err
	}
	return append(catalog, protocol), nil
}
