package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/risk"
)

const phonePasswordSigninCaptchaAction risk.Action = "identity.phone.password-signin"

// ComposeStoresWithPhoneSigninCaptcha selects native one-use CAPTCHA for
// verified phone/password cookie signin. Set PhoneSignin and its original
// phone pre-authentication profile. This selection does not enable HTTP;
// HTTPPhoneSignin separately selects the existing route. Phone MFA, device
// continuation and last-login-method writes are not supported by this profile.
// The same verifier configuration and custody rules apply as for email
// CAPTCHA; the graph selects a distinct action policy. Construction performs
// no I/O. Apply the selected migration catalog before serving requests.
func ComposeStoresWithPhoneSigninCaptcha(c StoreConfiguration, d ReferenceDependencies, captcha PasswordSigninCaptchaConfiguration) (StoreSet, error) {
	if err := validatePhoneSigninCaptchaSelection(c); err != nil {
		return StoreSet{}, err
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{phoneSigninCaptcha: &captcha})
}

func validatePhoneSigninCaptchaSelection(c StoreConfiguration) error {
	selected, passwordSignin := c.PhoneSignin, c.PasswordSignin
	if selected == nil || selected.Policy == nil || passwordSignin == nil || passwordSignin.PreAuth == nil || c.Session == nil {
		return invalidPhoneSigninCaptcha()
	}
	native := passwordSignin.Native
	if native.Transport != password.CookieSignin || native.Phone != nil || native.Username != nil {
		return invalidPhoneSigninCaptcha()
	}
	if selected.TrustedDeviceUse != nil || c.Session.LastLoginMethod != nil {
		return invalidPhoneSigninCaptcha()
	}
	return nil
}

func selectPhoneSigninCaptchaRisk(c StoreConfiguration) (StoreConfiguration, error) {
	if err := validatePhoneSigninCaptchaSelection(c); err != nil {
		return StoreConfiguration{}, err
	}
	if c.DurableAdmission != nil {
		copy := *c.DurableAdmission
		policy, err := copy.Policy.WithPhonePasswordSigninCaptcha()
		if err != nil {
			return StoreConfiguration{}, invalidPhoneSigninCaptcha()
		}
		original := copy.Policy
		copy.Policy = policy
		c.DurableAdmission = &copy
		return rebindPasswordMFACounters(c, original, policy), nil
	}
	original := c.Velocity.Native.Policy
	policy, err := original.WithPhonePasswordSigninCaptcha()
	if err != nil {
		return StoreConfiguration{}, invalidPhoneSigninCaptcha()
	}
	c.Velocity.Native.Policy = policy
	return rebindPasswordMFACounters(c, original, policy), nil
}

func (c PasswordSigninCaptchaConfiguration) composePhone(policy risk.Policy, signup *PasswordSignupCaptchaConfiguration) (passwordpg.SigninCaptchaConfig, error) {
	selected, err := policy.WithPhonePasswordSigninCaptcha()
	if err != nil || selected != policy {
		return passwordpg.SigninCaptchaConfig{}, invalidPhoneSigninCaptcha()
	}
	config, err := c.composeForAction(policy, signup, phonePasswordSigninCaptchaAction)
	if err != nil {
		return passwordpg.SigninCaptchaConfig{}, invalidPhoneSigninCaptcha()
	}
	return config, nil
}

type composedPhoneSigninCaptcha struct{ composedIdentifierSignin }

func (f composedPhoneSigninCaptcha) SigninWithCaptcha(ctx context.Context, r password.SigninRequest, token []byte) (password.SigninResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return password.SigninResult{}, err
	}
	defer done()
	return f.owner.SigninWithCaptcha(w, r, token)
}

func invalidPhoneSigninCaptcha() error {
	return identity.InvalidInputError{Field: "reference_phone_signin_captcha"}
}
