package reference

import (
	"context"
	"slices"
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
	switch s.state.features.ssoProviderEnable.scope.Protocol {
	case "oauth2":
		return appendSSORegistrationOAuthProtocolHistory(ctx, catalog)
	case "saml":
		return appendSSOSAMLProviderProtocolHistory(ctx, catalog)
	}
	return catalog, nil
}
