package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	magicpg "github.com/faustbrian/go-identity/magiclink/postgres"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferenceRequiredSSORejectsUngatedSelections(t *testing.T) {
	for name, selectFeature := range map[string]func(*StoreConfiguration){
		"native email OTP without HTTP": func(c *StoreConfiguration) { c.OTP.Signin = &otppg.SigninConfig{} },
		"email OTP HTTP":                func(c *StoreConfiguration) { c.HTTPEmailSignin = &HTTPEmailSigninConfiguration{} },
		"phone OTP":                     func(c *StoreConfiguration) { c.PhoneOTPSignin = &PhoneOTPSigninConfiguration{} },
		"native magic link without HTTP": func(c *StoreConfiguration) {
			c.MagicLink = &MagicLinkConfiguration{Consume: &magicpg.ConsumeConfig{}}
		},
		"magic link HTTP": func(c *StoreConfiguration) { c.HTTPMagicLink = &HTTPMagicLinkConfiguration{} },
		"registration verification signin": func(c *StoreConfiguration) {
			c.PasswordSignup = &PasswordSignupConfiguration{VerificationSignin: &passwordpg.VerificationSigninConfig{}}
		},
		"social signin": func(c *StoreConfiguration) {
			c.SocialOAuth = &SocialOAuthConfiguration{Signin: &SocialOAuthSigninConfiguration{}}
		},
		"OAuth proxy":      func(c *StoreConfiguration) { c.OAuthProxyPreview = &OAuthProxyPreviewConfiguration{} },
		"One Tap":          func(c *StoreConfiguration) { c.OneTap = &OneTapConfiguration{} },
		"passkey":          func(c *StoreConfiguration) { c.Passkey = &PasskeyConfiguration{} },
		"guest upgrade":    func(c *StoreConfiguration) { c.Anonymous = &AnonymousConfiguration{} },
		"username sign-in": func(c *StoreConfiguration) { c.Username = &UsernameConfiguration{Signin: true} },
		"phone password":   func(c *StoreConfiguration) { c.PhoneSignin = &PhoneSigninConfiguration{} },
	} {
		t.Run(name, func(t *testing.T) {
			c := referenceRequiredSSOFixture()
			selectFeature(&c)
			stores, err := ComposeStores(c, ReferenceDependencies{})
			var invalid identity.InvalidInputError
			if stores.state != nil || !errors.As(err, &invalid) || invalid.Field != "reference_required_sso_signin" {
				t.Fatalf("expected the Reference SSO guard before adapter construction; got %v", err)
			}
		})
	}
}

func TestReferenceRequiredSSORequiresUsableTOTPProfile(t *testing.T) {
	for name, selectFeature := range map[string]func(*StoreConfiguration){
		"missing TOTP owner":            func(c *StoreConfiguration) { c.PasswordSignin.TOTP = nil },
		"missing TOTP selection":        func(c *StoreConfiguration) { c.PasswordSignin.MFA.AllowedMethods = []string{"otp"} },
		"missing primary session owner": func(c *StoreConfiguration) { c.Session = nil },
		"different session schemas": func(c *StoreConfiguration) {
			c.Session.Native.Execution.Repository.Schema = "different_session_store"
		},
		"bearer primary": func(c *StoreConfiguration) { c.PasswordSignin.Native.Transport = password.BearerSignin },
		"typed nil SSO policy": func(c *StoreConfiguration) {
			c.PasswordSignin.Native.SigninPolicy = (*ssopg.EnforcementSigninPolicy)(nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := referenceRequiredSSOFixture()
			selectFeature(&c)
			stores, err := ComposeStores(c, ReferenceDependencies{})
			var invalid identity.InvalidInputError
			if stores.state != nil || !errors.As(err, &invalid) || invalid.Field != "reference_required_sso_profile" {
				t.Fatalf("expected the Reference SSO profile guard before adapter construction; got %v", err)
			}
		})
	}
}

func TestReferenceRequiredSSOSelectionKeepsVerificationOnlySignup(t *testing.T) {
	c := referenceRequiredSSOFixture()
	c.PasswordSignup = &PasswordSignupConfiguration{}
	c.PasswordSignin.MFA.AllowedMethods = nil // Native default is TOTP.
	if err := validateRequiredSSOSelection(c); err != nil {
		t.Fatalf("verification-only registration does not issue a session: %v", err)
	}
	c.PasswordSignin.Native.SigninPolicy = nil
	c.OTP.Signin = &otppg.SigninConfig{}
	if err := validateRequiredSSOSelection(c); err != nil {
		t.Fatalf("an unselected SSO profile must not restrict existing signup or signin: %v", err)
	}
}

func referenceRequiredSSOFixture() StoreConfiguration {
	return StoreConfiguration{
		OTP: &OTPSendConfiguration{}, Session: &SessionConfiguration{},
		PasswordSignin: &PasswordSigninConfiguration{
			Native: passwordpg.SigninConfig{SigninPolicy: ssopg.EnforcementSigninPolicy{}},
			MFA:    &passwordpg.MFAChallengeConfig{AllowedMethods: []string{"totp"}},
			TOTP:   &PasswordTOTPConfiguration{},
		},
	}
}
