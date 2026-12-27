package reference

import (
	identity "github.com/faustbrian/go-identity"
	oauthhttp "github.com/faustbrian/go-identity/http/oauthserver"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

// ComposeStoresWithOAuthPairwiseAccountSelection selects standalone account
// choice for the existing managed confidential pairwise issuer. Install its
// existing pairwise and account-set histories and activate the registered key
// before use. Native membership, independent cookies/CSRF and original OAuth
// Work remain authoritative. Defaults, public profiles, max_age and other
// prompt combinations are unchanged. HTTP remains independently selected.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPairwiseAccountSelection(c StoreConfiguration, d ReferenceDependencies, policy oidc.SubjectPolicyConfig) (StoreSet, error) {
	return composePairwiseAccountSelection(c, d, policy, selectedAccountNoAge)
}

func composePairwiseAccountSelection(c StoreConfiguration, d ReferenceDependencies, policy oidc.SubjectPolicyConfig, age selectedAccountAgeProfile) (StoreSet, error) {
	if c.OAuthConfidentialOIDC == nil || c.OAuthPublicOIDC != nil || c.Session == nil || c.Session.AccountSets == nil || !c.Session.AccountSetHistory {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_pairwise_account_selection"}
	}
	if c.HTTPOAuthConfidentialOIDC != nil && (c.HTTPPreAuth == nil || c.HTTPPreAuth.AccountSetBootstrapKey == nil || c.HTTPSession == nil || !c.HTTPSession.AccountEnrollment || c.HTTPPasswordSignin == nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_pairwise_account_selection_http"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcPairwise: &policy, oidcPairwiseAccountSelection: true, oidcSelectedImmediateFreshness: age >= selectedAccountImmediate, oidcSelectedMaximumAge: age == selectedAccountMaxAge})
}

func pairwiseAccountSelectionHTTP(c StoreConfiguration, selected bool) *oauthhttp.AccountSelectionAuthorizationConfig {
	if !selected || c.HTTPOAuthConfidentialOIDC == nil {
		return nil
	}
	return &oauthhttp.AccountSelectionAuthorizationConfig{Audience: c.Session.Native.Validation.Audience, BootstrapKey: *c.HTTPPreAuth.AccountSetBootstrapKey}
}
