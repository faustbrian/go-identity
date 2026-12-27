package reference

// ComposeStoresWithOAuthPublicOIDCFreshAccountSelection adds only the
// default-subject select_account+max_age=0 profile. Genuine selected-account
// password reauthentication remains independent of the original actor's
// session and enrolled account-container choice. No session or UI is created
// by OAuth; positive age, pairwise and other prompt combinations stay closed.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPublicOIDCFreshAccountSelection(c StoreConfiguration, d ReferenceDependencies, browser OAuthPublicOIDCBrowserConfiguration) (StoreSet, error) {
	return composePublicOIDCAccountSelection(c, d, browser, selectedAccountImmediate)
}
