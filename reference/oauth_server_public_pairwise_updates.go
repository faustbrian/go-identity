package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

// ComposeStoresWithOAuthPublicOIDCPairwise selects managed public, secretless,
// openid-only pairwise clients from the exact PublicPairwiseRegistrations
// ceiling. The supplied encrypted subject policy uses the existing keyring and
// must match every registration. Apply the public issuer and pairwise histories,
// then install and activate subject custody before use. HTTP remains optional;
// client metadata updates, claims and confidential pairwise stay unselected.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPublicOIDCPairwise(c StoreConfiguration, d ReferenceDependencies, policy oidc.SubjectPolicyConfig) (StoreSet, error) {
	if c.OAuthPublicOIDC == nil || c.OAuthConfidentialOIDC != nil || c.HTTPOAuthConfidentialOIDC != nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc_pairwise"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcPairwise: &policy})
}

// ComposeStoresWithOAuthServerPublicPairwiseClientUpdates additionally selects
// the existing keyed client-update HTTPS operation and shared administrative
// quota. Protocol.ManagedClients must explicitly select PublicOIDCUpdates and
// PublicPairwiseUpdates. Native management retains original public none/no-secret
// custody and the exact registered subject policy; no create/delete routes or
// extra claims are enabled. Apply existing issuer, pairwise, client-update and
// shared atomic rate histories before accepting traffic.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthServerPublicPairwiseClientUpdates(c StoreConfiguration, d ReferenceDependencies, policy oidc.SubjectPolicyConfig, selection OAuthOIDCClientCreateConfiguration) (StoreSet, error) {
	if c.OAuthPublicOIDC == nil || c.HTTPOAuthPublicOIDC == nil || c.OAuthConfidentialOIDC != nil || c.HTTPOAuthConfidentialOIDC != nil || c.HTTPRate == nil || c.HTTPPasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_pairwise_client_updates"}
	}
	rate := *c.HTTPRate
	rate.AtomicAdmission = true
	c.HTTPRate = &rate
	mutations := OAuthOIDCClientMutationsConfiguration{OAuthOIDCClientCreateConfiguration: selection, Update: true}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcPairwise: &policy, oidcClientMutations: &mutations})
}

func (a OAuthPublicOIDCAdministration) pairwiseSelected() bool {
	s := a.native.state
	return s != nil && s.features != nil && s.features.oauthConfidentialOIDC != nil && s.features.oauthConfidentialOIDC.public && s.features.oauthConfidentialOIDC.pairwise != nil
}

// InstallPairwiseSubjectKey stages the configured exact encrypted subject key
// through the same native owner; it neither activates the key nor mounts a route.
func (a OAuthPublicOIDCAdministration) InstallPairwiseSubjectKey(ctx context.Context) error {
	return a.native.InstallPairwiseSubjectKey(ctx)
}

// ActivatePairwiseSubjectKey activates the already installed configured subject
// key through native authority without changing existing pairwise subjects.
func (a OAuthPublicOIDCAdministration) ActivatePairwiseSubjectKey(ctx context.Context) error {
	return a.native.ActivatePairwiseSubjectKey(ctx)
}
