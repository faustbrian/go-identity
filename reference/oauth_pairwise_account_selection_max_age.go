package reference

import oidc "github.com/faustbrian/go-oauth-server/oidc"

// ComposeStoresWithOAuthPairwiseMaxAgeAccountSelection adds positive max_age
// to registered confidential pairwise account choice through the existing
// selected-age owner. Current enrolled B retains its original authentication;
// only expired B needs genuine same-account B2 under original A custody. The
// original continuation/deadline and late stable-sector binding remain owned
// by native OAuth Work. Existing selected-age suffix/readiness and independent
// HTTP configuration apply, including native-only composition without HTTP.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPairwiseMaxAgeAccountSelection(c StoreConfiguration, d ReferenceDependencies, policy oidc.SubjectPolicyConfig) (StoreSet, error) {
	return composePairwiseAccountSelection(c, d, policy, selectedAccountMaxAge)
}
