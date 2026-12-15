package reference

import identity "github.com/faustbrian/go-identity"

// ComposeStoresWithPasswordOTPSessionRefresh admits original completed password
// plus secondary-OTP sessions on the existing cookie refresh route. It requires
// PasswordSignin's native MFA/OTP owners and HTTPSession.Refresh, and preserves
// the original password and factor provenance, remember choice and lifetime.
// It selects neither TOTP nor other additional refresh profiles and performs no
// migrations or I/O. Like ComposeStores, borrowed dependencies remain caller-owned.
func ComposeStoresWithPasswordOTPSessionRefresh(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.Session == nil || c.HTTPSession == nil || c.HTTPSession.Refresh == nil ||
		c.PasswordSignin == nil || c.PasswordSignin.MFA == nil || c.PasswordSignin.OTP == nil ||
		c.HTTPMagicLinkSessionRefresh || c.HTTPEmailOTPSessionRefresh || c.HTTPPasskeySessionRefresh {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_session_refresh"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{sessionRefresh: passwordOTPSessionRefreshProfile})
}
