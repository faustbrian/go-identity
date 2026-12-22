package reference

import (
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// PasswordSignupCaptchaConfiguration selects one CAPTCHA verifier profile and
// its dedicated PostgreSQL evidence schema. The caller owns the bounded
// provider adapter and its lifetime; use its Verify callback. Reference owns
// the native issuer/store and keeps the existing shared velocity authority.
// Leave Replay.Policy and Issuer.Replay/Executor unset: Reference binds the
// original replay configuration to its selected signup admission policy.
// Install the selected migration catalog before enabling this profile.
type PasswordSignupCaptchaConfiguration struct {
	ConfigurationID    string
	Schema             string
	Replay             risk.CaptchaReplayPolicyConfig
	Issuer             risk.CaptchaEvidenceIssuerConfig
	EnvelopeKeys       map[string][]byte
	CurrentEnvelopeKey string
	// ManagedSite optionally binds the served verifier to the managed CAPTCHA
	// site row (see captcha_configuration_successor.md). Pass the same
	// configuration the operator uses; Site.Schema must equal Schema and
	// Issuer must be its Initial, Current or Next verifier. Issuance and use
	// then follow the committed revision: after a change the old verifier is
	// refused and the new one must be served by recomposing. Supported by
	// email and username signup and the password, username, phone, passkey
	// and OTP signin profiles only. Also set
	// StoreConfiguration.CanonicalLifecycleOutboxHistory: the operator's
	// configuration changes publish canonical lifecycle events.
	ManagedSite *ManagedCaptchaConfiguration
}

func (PasswordSignupCaptchaConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.PasswordSignupCaptchaConfiguration(redacted)")
}

func (PasswordSignupCaptchaConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

func (PasswordSignupCaptchaConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// Select the policy before either supported velocity configuration constructs
// its counter owner. The evaluator and router must hold the same policy value.
func selectPasswordSignupCaptchaRisk(c StoreConfiguration) (StoreConfiguration, error) {
	if c.PasswordSignup == nil || c.PasswordSignup.Captcha == nil {
		return c, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_password_signup_captcha"}
	if c.PasswordSignup.Native.Captcha != nil || c.PasswordSignup.Native.Username != nil {
		return StoreConfiguration{}, invalid
	}
	if c.DurableAdmission != nil {
		copy := *c.DurableAdmission
		policy, err := copy.Policy.WithPasswordSignupCaptcha()
		if err != nil {
			return StoreConfiguration{}, invalid
		}
		copy.Policy = policy
		c.DurableAdmission = &copy
	} else {
		policy, err := c.Velocity.Native.Policy.WithPasswordSignupCaptcha()
		if err != nil {
			return StoreConfiguration{}, invalid
		}
		c.Velocity.Native.Policy = policy
	}
	return c, nil
}

func composePasswordSignupCaptcha(c PasswordSignupCaptchaConfiguration, n *passwordpg.SignupConfig, selected risk.Policy) error {
	invalid := identity.InvalidInputError{Field: "reference_password_signup_captcha"}
	if n == nil || n.Captcha != nil || c.Issuer.Executor != nil ||
		c.Issuer.Replay != (risk.CaptchaReplayPolicy{}) || c.Replay.Policy != (risk.Policy{}) {
		return invalid
	}
	action := risk.Action("identity.password.signup")
	withCaptcha := risk.Policy.WithPasswordSignupCaptcha
	if n.Username != nil {
		action = usernameSignupCaptchaAction
		withCaptcha = risk.Policy.WithUsernameSignupCaptcha
	}
	if configured, err := withCaptcha(selected); err != nil || configured != selected {
		return invalid
	}
	policy, err := withCaptcha(n.Screening.Policy)
	if err != nil {
		return invalid
	}
	screening, err := policy.Admit(action)
	admission, selectedErr := selected.Admit(action)
	if err != nil || selectedErr != nil || screening.PolicyVersion != admission.PolicyVersion {
		return invalid
	}
	c.Replay.Policy = selected
	c.Issuer.Replay, err = risk.NewCaptchaReplayPolicy(c.Replay)
	if err != nil {
		return invalid
	}
	custody, err := risk.NewCaptchaEvidenceCustody(c.Issuer)
	if err != nil {
		return invalid
	}
	config := riskpg.Config{
		Schema: c.Schema, PolicyVersion: admission.PolicyVersion, EvidenceKeys: c.Issuer.Keys,
		EnvelopeKeys: c.EnvelopeKeys, CurrentEnvelopeKey: c.CurrentEnvelopeKey,
		CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true,
	}
	if c.ManagedSite != nil {
		if config.CaptchaSiteConfiguration, err = managedCaptchaServing(*c.ManagedSite, c.Schema, custody); err != nil {
			return invalid
		}
	}
	store, err := riskpg.NewRepository(config)
	if err != nil {
		return invalid
	}
	n.Screening.Policy = policy
	n.Captcha = &passwordpg.SignupCaptchaConfig{ConfigurationID: c.ConfigurationID, Repository: store, Issuer: c.Issuer}
	return nil
}
