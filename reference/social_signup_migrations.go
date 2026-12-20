package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Select existing directory histories once, then append the MFA owner's
// forward-only provenance expansion after all narrower signup predecessors.
func (s StoreSet) socialSignupMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.socialOAuth == nil || f.socialOAuth.signin == nil || f.socialOAuth.signin.signup == nil {
		return catalog, nil
	}
	var err error
	catalog, err = identifierMutationMigrationCatalog(ctx, catalog)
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
	for _, h := range catalog {
		if h.namespace == "identity_mfa" {
			base = fixedMigrationSource(h.history)
		}
	}
	if len(base) == 0 {
		return nil, identity.InvalidInputError{Field: "reference_oauth_signup_factors"}
	}
	// This separate ledger retains a fixed allocation independent of which
	// narrower signup histories were previously selected.
	steps, err := (mfapg.OAuthSignupMigrationSource{Base: base, Version: 100, ValidationVersion: 101}).Load(ctx)
	if err != nil {
		return nil, err
	}
	steps = steps[len(steps)-2:]
	owners := map[migrations.Version]ModuleID{}
	for _, step := range steps {
		owners[step.Version()] = "identity/mfa/postgres"
	}
	return append(catalog, migrationHistory{namespace: "identity_oauth_signup_factors", history: steps, owners: owners, guards: []migrationGuard{{version: steps[0].Version(), schema: "identity_mfa", constraints: []string{"factor_authorities.factor_authorities_initialized_purpose_oauth_v1"}}}}), nil
}
