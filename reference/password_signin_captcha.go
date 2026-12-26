package reference

import (
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// PasswordSigninCaptchaConfiguration selects one native CAPTCHA verifier for
// a selected password-cookie signin profile. The caller owns the bounded,
// concurrency-safe provider callback and clock. The native owner freezes
// retained configuration.
// Leave Replay.Policy and Issuer.Replay/Executor unset: the graph supplies its
// exact selected admission policy and the native service owns execution.
// Co-selected signup CAPTCHA must share the schema, envelope keys and replay
// custody. Its verifier and expected action may differ. Reset CAPTCHA has a
// separate composition selector and is not enabled by this configuration.
type PasswordSigninCaptchaConfiguration PasswordSignupCaptchaConfiguration

// Format hides provider configuration and retained key material.
func (PasswordSigninCaptchaConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.PasswordSigninCaptchaConfiguration(redacted)")
}

// MarshalJSON rejects implicit export of the selected verifier configuration.
func (PasswordSigninCaptchaConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit export of the selected verifier configuration.
func (PasswordSigninCaptchaConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// ComposeStoresWithPasswordSigninCaptcha opts verified-email/password browser
// signin into native one-use CAPTCHA. HTTPPasswordSignin separately selects its
// routes. Ordinary Signin fails closed; RecoverSignin remains provider-free.
// With PasswordSignin.MFA an enrolled account's CAPTCHA-verified attempt
// continues to MFA: the CAPTCHA use is consumed with the challenge and
// completion asks for no CAPTCHA. With Session.LastLoginMethod the fresh
// session records the advisory method as without CAPTCHA. This profile does
// not select bearer, username or phone signin. Construction performs no I/O; install the selected
// migration catalog before serving traffic. Do not mutate inputs concurrently.
func ComposeStoresWithPasswordSigninCaptcha(c StoreConfiguration, d ReferenceDependencies, captcha PasswordSigninCaptchaConfiguration) (StoreSet, error) {
	if err := validatePasswordSigninCaptchaSelection(c); err != nil {
		return StoreSet{}, err
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{signinCaptcha: &captcha})
}

func validatePasswordSigninCaptchaSelection(c StoreConfiguration) error {
	if c.PasswordSignin == nil {
		return invalidPasswordSigninCaptcha()
	}
	p := c.PasswordSignin
	// The native CAPTCHA constructor owns only the email/cookie primary. The
	// other constructors retain their own factor, identifier and write graphs.
	if p.Native.Transport != password.CookieSignin || p.Native.Username != nil || p.Native.Phone != nil ||
		c.Username != nil && c.Username.Signin || c.PhoneSignin != nil {
		return invalidPasswordSigninCaptcha()
	}
	return nil
}

// Select before constructing either counter owner: evaluation and counters
// must retain the same immutable action-specific policy, not equivalent copies.
func selectPasswordSigninCaptchaRisk(c StoreConfiguration) (StoreConfiguration, error) {
	if err := validatePasswordSigninCaptchaSelection(c); err != nil {
		return StoreConfiguration{}, err
	}
	if c.DurableAdmission != nil {
		copy := *c.DurableAdmission
		policy, err := copy.Policy.WithPasswordSigninCaptcha()
		if err != nil {
			return StoreConfiguration{}, invalidPasswordSigninCaptcha()
		}
		original := copy.Policy
		copy.Policy = policy
		c.DurableAdmission = &copy
		return rebindPasswordMFACounters(c, original, policy), nil
	}
	original := c.Velocity.Native.Policy
	policy, err := original.WithPasswordSigninCaptcha()
	if err != nil {
		return StoreConfiguration{}, invalidPasswordSigninCaptcha()
	}
	c.Velocity.Native.Policy = policy
	return rebindPasswordMFACounters(c, original, policy), nil
}

// rebindPasswordMFACounters moves every password-first MFA counter that still
// holds the original admission policy onto the CAPTCHA-selected one, so the
// MFA completions and the TOTP, OTP and security-key enrollments (which also
// carry active TOTP step-up) keep the graph's single counter policy. A
// counter selected with another policy is left for its owner to refuse.
func rebindPasswordMFACounters(c StoreConfiguration, original, selected risk.Policy) StoreConfiguration {
	if selected == original {
		return c
	}
	rebind := func(config riskpg.Config) riskpg.Config {
		if config.CommandCounters != nil && config.CommandCounters.Policy == original {
			counters := *config.CommandCounters
			counters.Policy = selected
			config.CommandCounters = &counters
		}
		return config
	}
	if p := c.PasswordSignin; p != nil {
		signin := *p
		if p.TOTP != nil {
			totp := *p.TOTP
			totp.Counters = rebind(totp.Counters)
			signin.TOTP = &totp
		}
		if p.Recovery != nil {
			recovery := *p.Recovery
			recovery.Counters = rebind(recovery.Counters)
			signin.Recovery = &recovery
		}
		if p.OTP != nil {
			otp := *p.OTP
			otp.Counters = rebind(otp.Counters)
			signin.OTP = &otp
		}
		c.PasswordSignin = &signin
	}
	if u := c.Username; u != nil && u.TOTP != nil {
		username, totp := *u, *u.TOTP
		totp.Completion.Counters = rebind(totp.Completion.Counters)
		username.TOTP = &totp
		c.Username = &username
	}
	if p := c.PhoneSignin; p != nil && p.TOTP != nil {
		phone, totp := *p, *p.TOTP
		totp.Completion.Counters = rebind(totp.Completion.Counters)
		phone.TOTP = &totp
		c.PhoneSignin = &phone
	}
	if e := c.MFAEnrollment; e != nil {
		enrollment := *e
		enrollment.Native.Counters = rebind(enrollment.Native.Counters)
		c.MFAEnrollment = &enrollment
	}
	if e := c.MFAOTPEnrollment; e != nil {
		enrollment := *e
		enrollment.Native.Counters = rebind(enrollment.Native.Counters)
		c.MFAOTPEnrollment = &enrollment
	}
	if k := c.SecurityKeys; k != nil && k.Enrollment != nil {
		keys, enrollment := *k, *k.Enrollment
		enrollment.Native.Counters = rebind(enrollment.Native.Counters)
		keys.Enrollment = &enrollment
		c.SecurityKeys = &keys
	}
	return c
}

func (c PasswordSigninCaptchaConfiguration) compose(policy risk.Policy, signup *PasswordSignupCaptchaConfiguration) (passwordpg.SigninCaptchaConfig, error) {
	selected, err := policy.WithPasswordSigninCaptcha()
	if err != nil || selected != policy {
		return passwordpg.SigninCaptchaConfig{}, invalidPasswordSigninCaptcha()
	}
	return c.composeForAction(policy, signup, "identity.password.signin")
}

func (c PasswordSigninCaptchaConfiguration) composeForAction(policy risk.Policy, signup *PasswordSignupCaptchaConfiguration, action risk.Action) (passwordpg.SigninCaptchaConfig, error) {
	var zero passwordpg.SigninCaptchaConfig
	if c.Issuer.Verify == nil || c.Issuer.Clock == nil {
		return zero, invalidPasswordSigninCaptcha()
	}
	admission, err := policy.Admit(action)
	if err != nil {
		return zero, invalidPasswordSigninCaptcha()
	}
	issuer, custody, err := bindReferenceResetCaptcha(c.Replay, c.Issuer, policy)
	if err != nil {
		return zero, invalidPasswordSigninCaptcha()
	}
	if signup != nil && !PasswordResetCaptchaConfiguration(c).sharesStorageWith(*signup, policy, custody, admission.PolicyVersion) {
		return zero, invalidPasswordSigninCaptcha()
	}
	config := riskpg.Config{
		Schema: c.Schema, PolicyVersion: admission.PolicyVersion, EvidenceKeys: issuer.Keys,
		EnvelopeKeys: c.EnvelopeKeys, CurrentEnvelopeKey: c.CurrentEnvelopeKey,
		CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true,
	}
	if c.ManagedSite != nil {
		if config.CaptchaSiteConfiguration, err = managedCaptchaServing(*c.ManagedSite, c.Schema, custody); err != nil {
			return zero, invalidPasswordSigninCaptcha()
		}
	}
	repository, err := riskpg.NewRepository(config)
	if err != nil {
		return zero, invalidPasswordSigninCaptcha()
	}
	return passwordpg.SigninCaptchaConfig{ConfigurationID: c.ConfigurationID, Repository: repository, Issuer: issuer}, nil
}

func invalidPasswordSigninCaptcha() error {
	return identity.InvalidInputError{Field: "reference_password_signin_captcha"}
}
