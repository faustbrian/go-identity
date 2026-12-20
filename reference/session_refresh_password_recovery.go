package reference

import identity "github.com/faustbrian/go-identity"

// ComposeStoresWithPasswordRecoverySessionRefresh explicitly admits completed
// password/recovery-code sessions on the existing cookie refresh route. It
// requires PasswordSignin's native MFA/recovery owner and HTTPSession.Refresh.
// The original consumed recovery-set provenance, authentication time, remember
// choice and absolute lifetime remain historical; current password, confirmed
// factor enrollment and account-wide factor generation are checked by the
// existing native rotation owner in its sole Work. No recovery code is reused.
//
// TOTP, secondary OTP and other additional refresh profiles are not selected.
// Default composition is unchanged. Construction performs no migrations or IO;
// like ComposeStores, borrowed dependencies remain caller-owned.
func ComposeStoresWithPasswordRecoverySessionRefresh(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.Session == nil || c.HTTPSession == nil || c.HTTPSession.Refresh == nil ||
		c.PasswordSignin == nil || c.PasswordSignin.MFA == nil || c.PasswordSignin.Recovery == nil ||
		c.HTTPMagicLinkSessionRefresh || c.HTTPEmailOTPSessionRefresh || c.HTTPPasskeySessionRefresh {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_session_refresh"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{sessionRefresh: passwordRecoverySessionRefreshProfile})
}
