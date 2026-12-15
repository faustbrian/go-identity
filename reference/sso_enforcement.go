package reference

import (
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// Reference recognizes its documented native SSO opt-in without interpreting
// application callbacks as proof that other sign-in owners honor that policy.
func validateRequiredSSOSelection(c StoreConfiguration) error {
	p := c.PasswordSignin
	if p == nil {
		return nil
	}
	policy, selected := referenceNativeRequiredSSOPolicy(p)
	if !selected {
		return nil
	}
	invalidProfile := identity.InvalidInputError{Field: "reference_required_sso_profile"}
	if policy == nil || c.Session == nil || c.OTP == nil || c.ProviderDiscovery != nil || c.OAuthWorkload != nil ||
		p.Native.Session.Schema != c.Session.Native.Execution.Repository.Schema ||
		p.Native.Transport != password.CookieSignin || p.MFA == nil || p.TOTP == nil {
		return invalidProfile
	}
	// The native password owner defaults an empty method list to TOTP.
	if methods := p.MFA.AllowedMethods; len(methods) != 0 && !slices.Contains(methods, "totp") {
		return invalidProfile
	}

	// These owners can issue ordinary sessions without the selected policy, or
	// are alternate password variants not qualified for this Reference profile.
	// Check native selections independently of HTTP route visibility.
	passwordless := c.OTP.Signin != nil || c.HTTPEmailSignin != nil || c.PhoneOTPSignin != nil || c.HTTPPhoneOTPSignin != nil || c.PhoneSignup != nil || c.HTTPPhoneSignup != nil ||
		c.MagicLink != nil && c.MagicLink.Consume != nil || c.HTTPMagicLink != nil ||
		c.PasswordSignup != nil && c.PasswordSignup.VerificationSignin != nil
	alternative := c.SocialOAuth != nil && c.SocialOAuth.Signin != nil || c.OAuthProxyPreview != nil ||
		c.OneTap != nil || c.Passkey != nil || c.Anonymous != nil
	otherPassword := p.Native.Username != nil || p.Native.Phone != nil ||
		c.Username != nil && c.Username.Signin || c.PhoneSignin != nil || c.HTTPPhoneSignin != nil
	if passwordless || alternative || otherPassword {
		return identity.InvalidInputError{Field: "reference_required_sso_signin"}
	}
	return nil
}

func referenceNativeRequiredSSOPolicy(c *PasswordSigninConfiguration) (*ssopg.EnforcementSigninPolicy, bool) {
	switch policy := c.Native.SigninPolicy.(type) {
	case ssopg.EnforcementSigninPolicy:
		return &policy, true
	case *ssopg.EnforcementSigninPolicy:
		return policy, true
	default:
		return nil, false
	}
}
