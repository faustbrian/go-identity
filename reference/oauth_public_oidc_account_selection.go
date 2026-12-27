package reference

import (
	identity "github.com/faustbrian/go-identity"
	oauthhttp "github.com/faustbrian/go-identity/http/oauthserver"
)

// ComposeStoresWithOAuthPublicOIDCAccountSelection selects standalone
// select_account for the default-subject managed public issuer. The existing
// native account-set owner, independently authenticated member cookies and
// synchronizers remain authoritative. Install its existing history first.
// Browser selects the already supported optional silent/fresh profiles; no
// pairwise selection, max_age combination, UI or provider driver is enabled.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPublicOIDCAccountSelection(c StoreConfiguration, d ReferenceDependencies, browser OAuthPublicOIDCBrowserConfiguration) (StoreSet, error) {
	return composePublicOIDCAccountSelection(c, d, browser, selectedAccountNoAge)
}

func composePublicOIDCAccountSelection(c StoreConfiguration, d ReferenceDependencies, browser OAuthPublicOIDCBrowserConfiguration, age selectedAccountAgeProfile) (StoreSet, error) {
	if c.OAuthPublicOIDC == nil || c.Session == nil || c.Session.AccountSets == nil || !c.Session.AccountSetHistory ||
		browser.ConsentReuseTTL != 0 && !validPublicOIDCConsentReuseTTL(browser.ConsentReuseTTL) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc_account_selection"}
	}
	if c.HTTPOAuthPublicOIDC != nil && (c.HTTPPreAuth == nil || c.HTTPPreAuth.AccountSetBootstrapKey == nil || c.HTTPSession == nil || !c.HTTPSession.AccountEnrollment || c.HTTPPasswordSignin == nil) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_public_oidc_account_selection_http"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcAccountSelection: true, oidcSelectedImmediateFreshness: age >= selectedAccountImmediate, oidcSelectedMaximumAge: age == selectedAccountMaxAge, oidcPublicFresh: browser.FreshAuthentication, oidcPublicSilent: browser.ConsentReuseTTL})
}

func publicOIDCAccountSelectionHTTP(c StoreConfiguration, selected bool) *oauthhttp.AccountSelectionAuthorizationConfig {
	if !selected || c.HTTPOAuthPublicOIDC == nil {
		return nil
	}
	return &oauthhttp.AccountSelectionAuthorizationConfig{Audience: c.Session.Native.Validation.Audience, BootstrapKey: *c.HTTPPreAuth.AccountSetBootstrapKey}
}
