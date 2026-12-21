package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func (s StoreSet) enterpriseOAuth2JITMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	selected := s.state.features.enterpriseOAuth2
	if selected == nil || !selected.jitHistory {
		return catalog, nil
	}
	return appendEnterpriseOAuth2JITHistory(ctx, catalog)
}

func appendEnterpriseOAuth2JITHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if len(catalog) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_enterprise_oauth2_jit_history"}
	}
	// Reuse the published normalization, retirement, subject and shared MFA
	// provenance identities. Their OIDC names do not select an OIDC runtime.
	shared, err := enterpriseOIDCJITMigrationCatalog(ctx, []migrationHistory{catalog[0]})
	if err != nil {
		return nil, err
	}
	for _, required := range shared[1:] {
		index := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == required.namespace })
		if index < 0 {
			catalog = append(catalog, required)
			continue
		}
		installed := catalog[index].history
		if len(installed) < len(required.history) || !slices.Equal(required.history, installed[:len(required.history)]) {
			return nil, identity.InvalidInputError{Field: "reference_enterprise_oauth2_jit_history"}
		}
	}

	factors, err := (mfapg.SSOOIDCJITFactorMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2, ValidationVersion: 3, IndexVersion: 4}).LoadOffline(ctx)
	if err != nil {
		return nil, err
	}
	full, err := (mfapg.SSOOAuth2JITFactorMigrationSource{Base: fixedMigrationSource(factors), Version: 5, ValidationVersion: 6, IndexVersion: 7}).LoadOffline(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: "identity_enterprise_oauth2_jit_factors", history: full[len(factors):],
		owners: map[migrations.Version]ModuleID{5: "identity/mfa/postgres", 6: "identity/mfa/postgres", 7: "identity/mfa/postgres"},
		guards: []migrationGuard{{version: 5, schema: "identity_mfa", columns: []string{"factor_authorities.sso_oauth2_initialized_purpose"},
			constraints: []string{"factor_authorities.factor_authorities_initialization_provenance_v2", "factor_authorities.factor_authorities_sso_oauth2_command_fkey"}},
			{version: 7, schema: "identity_mfa", tables: []string{"factor_authorities_sso_oauth2_command_unique"}}}}), nil
}
