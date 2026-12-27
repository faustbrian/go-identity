package reference

type selectedAccountAgeProfile uint8

const (
	selectedAccountNoAge selectedAccountAgeProfile = iota
	selectedAccountImmediate
	selectedAccountMaxAge
)

// ComposeStoresWithOAuthPublicOIDCMaxAgeAccountSelection adds default-subject
// positive max_age while preserving immediate and absent age. Selected B uses
// its genuine original authentication until its proof-derived deadline; only
// expired B requires a genuine same-account B2 step under original A custody.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPublicOIDCMaxAgeAccountSelection(c StoreConfiguration, d ReferenceDependencies, browser OAuthPublicOIDCBrowserConfiguration) (StoreSet, error) {
	return composePublicOIDCAccountSelection(c, d, browser, selectedAccountMaxAge)
}
