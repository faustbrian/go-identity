package ssohttp

import identityhttp "github.com/faustbrian/go-identity/http"

// NewProviderCredentialsRotateOAuth2Feature explicitly selects disabled static
// OAuth2 credential rotation on the same canonical route and closed request as
// NewProviderCredentialsRotateFeature. Protocol is trusted composition, never a
// browser field. The selected owner must use the matching native OAuth2 browser
// credential service and immutable organization/ingress-key profile.
//
// Original cookie, origin/CSRF, shared administrative admission and request-key
// custody remain unchanged. The native owner alone supplies current credentials
// authority, authenticated encrypted-reference handling and exact command recovery.
// Construction performs no ingress, native mutation or provider network I/O; no
// additional URL, registration, enablement or credential reveal is selected.
func NewProviderCredentialsRotateOAuth2Feature(c ProviderCredentialsRotateConfig) (identityhttp.Feature, error) {
	return newProviderCredentialsRotateFeature(c, "oauth2")
}
