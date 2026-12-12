package reference

import (
	"context"
	"slices"

	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func (s StoreSet) ssoProviderRegisterSAMLMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.ssoProviderRegisterSAML == nil {
		return catalog, nil
	}
	catalog, err := appendSSOProviderRegistrationMigrationHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	return appendSSOSAMLProviderProtocolHistory(ctx, catalog)
}

func appendSSOSAMLProviderProtocolHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	catalog, err := appendSSORegistrationOAuthProtocolHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_saml" }) {
		return catalog, nil
	}
	// Use the original enterprise history prefix. Do not select login,
	// replay, session issuance or signer metadata for disabled registration.
	protocol := migrationHistory{namespace: "identity_enterprise_saml", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &protocol, "sso/postgres", ssopg.ProviderSAMLProtocolMigrationSource{Version: 1, ValidationVersion: 2},
		migrationGuard{version: 1, schema: "sso_providers", constraints: []string{"providers.sso_providers_protocol_check"}, constraintValue: "saml"}); err != nil {
		return nil, err
	}
	return append(catalog, protocol), nil
}
