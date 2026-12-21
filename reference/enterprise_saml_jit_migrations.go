package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func (s StoreSet) enterpriseSAMLJITMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	selected := s.state.features.enterpriseSAML
	if selected == nil || !selected.jitHistory {
		return catalog, nil
	}
	if len(catalog) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_enterprise_saml_jit_history"}
	}
	// The native SAML source extends the exact OIDC/OAuth2 provenance prefix.
	// Reusing those namespaces selects storage only, never another protocol.
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oauth2_jit_factors" }) {
		var err error
		catalog, err = appendEnterpriseOAuth2JITHistory(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	oidc, err := (mfapg.SSOOIDCJITFactorMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2, ValidationVersion: 3, IndexVersion: 4}).LoadOffline(ctx)
	if err != nil {
		return nil, err
	}
	oauth2, err := (mfapg.SSOOAuth2JITFactorMigrationSource{Base: fixedMigrationSource(oidc), Version: 5, ValidationVersion: 6, IndexVersion: 7}).LoadOffline(ctx)
	if err != nil {
		return nil, err
	}
	full, err := (mfapg.SSOSAMLJITFactorMigrationSource{Base: fixedMigrationSource(oauth2), Version: 8, ValidationVersion: 9, IndexVersion: 10}).LoadOffline(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_enterprise_saml_jit_factors", history: full[len(oauth2):],
		owners: map[migrations.Version]ModuleID{8: "identity/mfa/postgres", 9: "identity/mfa/postgres", 10: "identity/mfa/postgres"},
		guards: []migrationGuard{{version: 8, schema: "identity_mfa", columns: []string{"factor_authorities.sso_saml_initialized_purpose"},
			constraints: []string{"factor_authorities.factor_authorities_initialization_provenance_v3", "factor_authorities.factor_authorities_sso_saml_command_fkey"}},
			{version: 10, schema: "identity_mfa", tables: []string{"factor_authorities_sso_saml_command_unique"}}}}), nil
}
