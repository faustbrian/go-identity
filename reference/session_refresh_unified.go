package reference

import identity "github.com/faustbrian/go-identity"

// ComposeStoresWithUnifiedSessionRefresh selects original completed
// password/TOTP and single-factor verified-email OTP sessions on the existing
// cookie refresh route, alongside ordinary password sessions. It requires the
// native PasswordSignin.MFA/TOTP and OTP.Signin owners, HTTPSession.Refresh and
// HTTPEmailOTPSessionRefresh. Each method preserves its original provenance,
// remember choice, authentication time and absolute expiry. The exact primary
// reader and one native rotation owner serve the selected methods without
// fallback or a second transaction.
//
// Magic-link and passkey refresh flags must remain false; their existing
// profiles, phone OTP, secondary OTP and recovery are not selected here. The
// default composition is unchanged. Construction performs no migrations or IO.
// Like ComposeStores, borrowed dependencies remain caller-owned.
func ComposeStoresWithUnifiedSessionRefresh(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.Session == nil || c.HTTPSession == nil || c.HTTPSession.Refresh == nil ||
		c.PasswordSignin == nil || c.PasswordSignin.MFA == nil || c.PasswordSignin.TOTP == nil ||
		c.OTP == nil || c.OTP.Signin == nil || !c.HTTPEmailOTPSessionRefresh ||
		c.HTTPMagicLinkSessionRefresh || c.HTTPPasskeySessionRefresh {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_session_refresh"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{sessionRefresh: unifiedSessionRefreshProfile})
}
