package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	native "github.com/faustbrian/go-passkey/postgres"
)

const passkeySigninCaptchaAction risk.Action = "identity.passkey.signin-verify"

// PasskeySigninCaptchaConfiguration selects one native CAPTCHA verifier for
// passkey completion. It does not change options, enrollment, discovery policy,
// or factor policy. The bounded, concurrency-safe provider callback and clock
// remain caller-owned. Leave Replay.Policy and Issuer.Replay/Executor unset:
// the graph supplies its exact admission policy and native execution owner.
// Co-selected password signup CAPTCHA must share storage and replay custody.
type PasskeySigninCaptchaConfiguration PasswordSignupCaptchaConfiguration

// Format hides provider configuration and retained key material.
func (PasskeySigninCaptchaConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.PasskeySigninCaptchaConfiguration(redacted)")
}

// MarshalJSON rejects implicit export of retained verifier configuration.
func (PasskeySigninCaptchaConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit export of retained verifier configuration.
func (PasskeySigninCaptchaConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// ComposeStoresWithPasskeySigninCaptcha explicitly requires native one-use
// CAPTCHA for this graph's passkey primary completion, including an independently
// selected TOTP continuation. Ordinary completion fails closed; options and
// metadata recovery keep their existing owners. HTTPPasskey remains a separate
// selection. Construction performs no I/O; install the selected migration
// catalog before serving. Borrowed configuration must not be mutated concurrently.
func ComposeStoresWithPasskeySigninCaptcha(c StoreConfiguration, d ReferenceDependencies, captcha PasskeySigninCaptchaConfiguration) (StoreSet, error) {
	if err := validatePasskeySigninCaptchaSelection(c); err != nil {
		return StoreSet{}, err
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{passkeySigninCaptcha: &captcha})
}

func validatePasskeySigninCaptchaSelection(c StoreConfiguration) error {
	if c.Passkey == nil || c.Passkey.Standalone != nil || c.Session == nil || c.OTP == nil || c.Delivery == nil ||
		c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey.Flow.Action != string(passkeySigninCaptchaAction) {
		return invalidPasskeySigninCaptcha()
	}
	return nil
}

// Select before constructing either counter owner. Only a protected counter
// policy already shared with the graph follows this immutable selection; a
// foreign policy retains the ordinary composition guard's denial.
func selectPasskeySigninCaptchaRisk(c StoreConfiguration, original risk.Policy) (StoreConfiguration, error) {
	if err := validatePasskeySigninCaptchaSelection(c); err != nil {
		return StoreConfiguration{}, err
	}
	base := c.Velocity.Native.Policy
	if c.DurableAdmission != nil {
		base = c.DurableAdmission.Policy
	}
	selected, err := base.WithPasskeySigninCaptcha()
	if err != nil {
		return StoreConfiguration{}, invalidPasskeySigninCaptcha()
	}
	if c.DurableAdmission != nil {
		copy := *c.DurableAdmission
		copy.Policy = selected
		c.DurableAdmission = &copy
	} else {
		c.Velocity.Native.Policy = selected
	}
	if counters := c.Passkey.Protected.CommandCounters; counters != nil && counters.Policy == original && selected != original {
		passkeyCopy, countersCopy := *c.Passkey, *counters
		countersCopy.Policy = selected
		passkeyCopy.Protected.CommandCounters = &countersCopy
		c.Passkey = &passkeyCopy
	}
	if totp := c.Passkey.TOTP; totp != nil {
		if counters := totp.Completion.Counters.CommandCounters; counters != nil && counters.Policy == original && selected != original {
			passkeyCopy, totpCopy, countersCopy := *c.Passkey, *totp, *counters
			countersCopy.Policy = selected
			totpCopy.Completion.Counters.CommandCounters = &countersCopy
			passkeyCopy.TOTP = &totpCopy
			c.Passkey = &passkeyCopy
		}
	}
	if enrollment := c.MFAEnrollment; enrollment != nil {
		if counters := enrollment.Native.Counters.CommandCounters; counters != nil && counters.Policy == original && selected != original {
			enrollmentCopy, countersCopy := *enrollment, *counters
			countersCopy.Policy = selected
			enrollmentCopy.Native.Counters.CommandCounters = &countersCopy
			c.MFAEnrollment = &enrollmentCopy
		}
	}
	return c, nil
}

func (c PasskeySigninCaptchaConfiguration) compose(policy risk.Policy, signup *PasswordSignupCaptchaConfiguration) (native.SigninCaptchaConfig, error) {
	selected, err := policy.WithPasskeySigninCaptcha()
	if err != nil || selected != policy {
		return native.SigninCaptchaConfig{}, invalidPasskeySigninCaptcha()
	}
	config, err := PasswordSigninCaptchaConfiguration(c).composeForAction(policy, signup, passkeySigninCaptchaAction)
	if err != nil {
		return native.SigninCaptchaConfig{}, invalidPasskeySigninCaptcha()
	}
	return native.SigninCaptchaConfig{ConfigurationID: config.ConfigurationID, Repository: config.Repository, Issuer: config.Issuer}, nil
}

// SigninWithCaptcha retains the original identified browser flow and genuine
// signed assertion. The native owner verifies and consumes provider evidence
// with the primary's protected effects; this adapter creates no evidence.
func (f *PasskeyService) SigninWithCaptcha(ctx context.Context, r native.SigninCompletion, token []byte) (native.SigninResult, error) {
	w, done, err := f.enterFixed(ctx)
	if err != nil {
		return native.SigninResult{}, err
	}
	defer done()
	return f.state.features.passkey.signin.SigninWithCaptcha(w, r, token)
}

// DiscoverableSigninWithCaptcha preserves explicitly selected identifier-free
// custody. Missing evidence and denials never fall back to ordinary completion
// or identified signin. Identity is resolved only by the native assertion owner.
func (f *PasskeyService) DiscoverableSigninWithCaptcha(ctx context.Context, r native.DiscoverableSigninCompletion, token []byte) (native.SigninResult, error) {
	w, done, err := f.enterFixed(ctx)
	if err != nil {
		return native.SigninResult{}, err
	}
	defer done()
	return f.state.features.passkey.signin.DiscoverableSigninWithCaptcha(w, r, token)
}

func invalidPasskeySigninCaptcha() error {
	return identity.InvalidInputError{Field: "reference_passkey_signin_captcha"}
}
