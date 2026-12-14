package ssohttp

import identityhttp "github.com/faustbrian/go-identity/http"

// NewProviderCredentialsRotateSAMLFeature explicitly selects disabled static
// SAML SP signing credential rotation on the same canonical route and closed
// request as NewProviderCredentialsRotateFeature. Protocol and signing purpose
// are trusted composition, never browser fields. The selected owner must use
// the matching native SAML browser signing credential service and immutable
// organization/ingress-key profile.
//
// Every invocation hands off its current cookie and synchronizer unchanged.
// The native owner alone supplies fresh credentials authority and exact original
// actor/key/intent recovery, without requiring the initiating browser session.
// Construction performs no ingress, native mutation or provider network I/O.
// No additional route, registration, enablement, IdP pin replacement or signing
// material disclosure is selected; existing OIDC and OAuth2 defaults are unchanged.
func NewProviderCredentialsRotateSAMLFeature(c ProviderCredentialsRotateConfig) (identityhttp.Feature, error) {
	return newProviderCredentialsRotateFeature(c, "saml")
}
