package reference

import oidc "github.com/faustbrian/go-oauth-server/oidc"

// ComposeStoresWithOAuthPairwiseFreshAccountSelection adds explicit max_age=0
// to the existing confidential registered-sector account-selection profile.
// Genuine B2 authentication, original A custody and native committed B choice
// are independently required; stable subject mapping binds only in original
// OAuth Work. Existing histories and independent HTTP selection are retained.
// Positive max_age, public pairwise and prompt combinations remain unavailable.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPairwiseFreshAccountSelection(c StoreConfiguration, d ReferenceDependencies, policy oidc.SubjectPolicyConfig) (StoreSet, error) {
	return composePairwiseAccountSelection(c, d, policy, selectedAccountImmediate)
}
