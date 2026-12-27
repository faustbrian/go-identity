package reference

import identity "github.com/faustbrian/go-identity"

// ComposeStoresWithOAuthConfidentialOIDCPhone selects default-subject managed
// Basic clients with exactly openid and phone. UserInfo projects only a current
// consented, native verified phone; ID tokens remain subject/authentication-only.
// Install the ordinary issuer and bearer UserInfo histories first. HTTP remains
// independently opt-in; this does not select public clients, metadata updates,
// pairwise subjects, logout or any other identity claim.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthConfidentialOIDCPhone(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil || c.OAuthPublicOIDC != nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_phone"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcPhone: true})
}
