package reference

import (
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	magicpg "github.com/faustbrian/go-identity/magiclink/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// MagicLinkRequestCaptchaConfiguration selects a bounded CAPTCHA verifier and
// its durable evidence store. Reference binds Replay.Policy, Issuer.Replay
// and Issuer.Executor; leave those fields unset. If signup CAPTCHA is also
// selected, both profiles must share the replay scope and retained storage.
type MagicLinkRequestCaptchaConfiguration PasswordSignupCaptchaConfiguration

// Format hides retained keys and verifier configuration.
func (MagicLinkRequestCaptchaConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.MagicLinkRequestCaptchaConfiguration(redacted)")
}

// MarshalJSON rejects implicit export of retained CAPTCHA custody.
func (MagicLinkRequestCaptchaConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit export of retained CAPTCHA custody.
func (MagicLinkRequestCaptchaConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// ComposeStoresWithMagicLinkRequestCaptcha requires CAPTCHA for native link
// requests only. HTTPMagicLink.Request remains the separate opt-in for the
// route; consumption, flow issuance and recovery keep their existing ports.
// Construction performs no I/O. Apply the selected migrations before serving.
func ComposeStoresWithMagicLinkRequestCaptcha(c StoreConfiguration, d ReferenceDependencies, captcha MagicLinkRequestCaptchaConfiguration) (StoreSet, error) {
	if c.MagicLink == nil || c.OTP == nil || c.Delivery == nil {
		return StoreSet{}, invalidMagicLinkRequestCaptcha()
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{magicLinkCaptcha: &captcha})
}

func selectMagicLinkCaptchaRisk(c StoreConfiguration) (StoreConfiguration, error) {
	if c.DurableAdmission != nil {
		selected := *c.DurableAdmission
		policy, err := selected.Policy.WithMagicLinkRequestCaptcha()
		if err != nil {
			return StoreConfiguration{}, invalidMagicLinkRequestCaptcha()
		}
		selected.Policy = policy
		c.DurableAdmission = &selected
		return c, nil
	}
	policy, err := c.Velocity.Native.Policy.WithMagicLinkRequestCaptcha()
	if err != nil {
		return StoreConfiguration{}, invalidMagicLinkRequestCaptcha()
	}
	c.Velocity.Native.Policy = policy
	return c, nil
}

func (c MagicLinkRequestCaptchaConfiguration) compose(policy risk.Policy, signup *PasswordSignupCaptchaConfiguration) (*magicpg.RequestCaptchaConfig, error) {
	selection, err := policy.Admit("identity.magic-link.request")
	if err != nil || c.ManagedSite != nil {
		return nil, invalidMagicLinkRequestCaptcha()
	}
	issuer, custody, err := bindReferenceResetCaptcha(c.Replay, c.Issuer, policy)
	if err != nil || signup != nil && !PasswordResetCaptchaConfiguration(c).sharesStorageWith(*signup, policy, custody, selection.PolicyVersion) {
		return nil, invalidMagicLinkRequestCaptcha()
	}
	repository, err := riskpg.NewRepository(riskpg.Config{Schema: c.Schema, PolicyVersion: selection.PolicyVersion, EvidenceKeys: issuer.Keys,
		EnvelopeKeys: c.EnvelopeKeys, CurrentEnvelopeKey: c.CurrentEnvelopeKey,
		CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		return nil, invalidMagicLinkRequestCaptcha()
	}
	return &magicpg.RequestCaptchaConfig{ConfigurationID: c.ConfigurationID, Repository: repository, Issuer: issuer}, nil
}

func invalidMagicLinkRequestCaptcha() error {
	return identity.InvalidInputError{Field: "reference_magic_link_request_captcha"}
}
