package reference

import identity "github.com/faustbrian/go-identity"

// ComposeStoresWithOAuthServerConfidentialEmailClientUpdates selects the
// existing confidential email issuer and its HTTPS client-update operation.
// Protocol.ManagedClients must explicitly select ConfidentialOIDCClaimsUpdates,
// ConfidentialOIDCUpdates and the exact openid/email creation ceiling. Existing
// Basic custody and fresh password-session/CSRF checks remain mandatory. Apply
// the existing client-update and shared atomic rate histories before use.
// No creation/deletion route is selected; ordinary email composition is unchanged.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthServerConfidentialEmailClientUpdates(c StoreConfiguration, d ReferenceDependencies, selection OAuthOIDCClientCreateConfiguration) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil || c.HTTPOAuthConfidentialOIDC == nil || c.OAuthPublicOIDC != nil || c.HTTPOAuthPublicOIDC != nil || c.HTTPRate == nil || c.HTTPPasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_server_confidential_claims_update"}
	}
	rate := *c.HTTPRate
	rate.AtomicAdmission = true
	c.HTTPRate = &rate
	mutations := OAuthOIDCClientMutationsConfiguration{OAuthOIDCClientCreateConfiguration: selection, Update: true}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcEmail: true, oidcClientMutations: &mutations})
}
