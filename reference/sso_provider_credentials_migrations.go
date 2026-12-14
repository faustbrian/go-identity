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
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc" }) {
		return catalog, nil
	}
	history, err := enterpriseProviderMigrationHistory(ctx, false, false)
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}
