package reference

import (
	"context"
	"slices"
)

func (s StoreSet) ssoProviderCredentialsMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.ssoProviderCredentials == nil {
		return catalog, nil
	}
	catalog, err := organizationCredentialAuthorityMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc" }) {
		history, err := enterpriseProviderMigrationHistory(ctx, false, false)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, history)
	}
	if s.state.features.ssoProviderCredentials.protocol == "oauth2" {
		return ssoProviderOAuth2MigrationCatalog(ctx, catalog)
	}
	if s.state.features.ssoProviderCredentials.protocol == "saml" {
		return appendSSOSAMLProviderProtocolHistory(ctx, catalog)
	}
	return catalog, nil
}
