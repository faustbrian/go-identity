package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Select the existing directory owners once; expand MFA provenance only after
// all narrower signup suffixes. No identities or factor state are backfilled.
func (s StoreSet) oneTapSignupMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features == nil || s.state.features.oneTap == nil || !s.state.features.oneTap.signup {
		return catalog, nil
	}
	catalog, err := identifierMutationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_username_kernel" }) {
		steps, err := (kernel.IdentifierNormalizationMigrationSource{Base: fixedMigrationSource(catalog[0].history), Version: 1800}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_username_kernel", history: steps[len(steps)-1:], owners: map[migrations.Version]ModuleID{1800: "identity/postgres"}, guards: []migrationGuard{{version: 1800, schema: "identity", columns: []string{"identifiers.normalization_profile", "identifiers.normalization_version"}}}})
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc_jit_directory" }) {
		catalog, err = enterpriseOIDCSubjectMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	var base fixedMigrationSource
	for _, history := range catalog {
		if history.namespace == "identity_mfa" {
			base = fixedMigrationSource(history.history)
		}
	}
	if len(base) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_onetap_signup_factors"}
	}
	steps, err := (mfapg.OneTapSignupMigrationSource{Base: base, Version: 200, ValidationVersion: 201}).Load(ctx)
	if err != nil {
		return nil, err
	}
	steps = steps[len(steps)-2:]
	return append(catalog, migrationHistory{namespace: "identity_onetap_signup_factors", history: steps, owners: map[migrations.Version]ModuleID{200: "identity/mfa/postgres", 201: "identity/mfa/postgres"}, guards: []migrationGuard{{version: 200, schema: "identity_mfa", constraints: []string{"factor_authorities.factor_authorities_initialized_purpose_onetap_v1"}}}}), nil
}
