package reference

import (
	"crypto/subtle"
	"fmt"
	"io"
	"slices"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// PasswordResetCaptchaConfiguration selects one native CAPTCHA verifier for
// email reset initiation. The caller owns the bounded provider callback; the
// graph supplies Replay.Policy, Issuer.Replay, and Issuer.Executor. Leave
// those fields unset. If CAPTCHA signup is also selected, both configurations
// must use the same schema, replay scope, and retained storage key custody.
// The verifier and expected action may differ between the two operations.
type PasswordResetCaptchaConfiguration PasswordSignupCaptchaConfiguration

// Format hides provider configuration and retained key material.
func (PasswordResetCaptchaConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.PasswordResetCaptchaConfiguration(redacted)")
}

// MarshalJSON rejects implicit export of the selected verifier configuration.
func (PasswordResetCaptchaConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit export of the selected verifier configuration.
func (PasswordResetCaptchaConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// ComposeStoresWithPasswordResetCaptcha opts the configured native email reset
// request into CAPTCHA. HTTPPasswordReset remains the separate opt-in for its
// routes. Classic completion and inspection keep their existing behavior.
// Like ComposeStores, this performs no I/O; apply the selected migration
// catalog before serving traffic. Do not mutate inputs during construction.
func ComposeStoresWithPasswordResetCaptcha(c StoreConfiguration, d ReferenceDependencies, captcha PasswordResetCaptchaConfiguration) (StoreSet, error) {
	if c.PasswordReset == nil {
		return StoreSet{}, invalidPasswordResetCaptcha()
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{resetCaptcha: &captcha})
}

func selectPasswordResetCaptchaRisk(c StoreConfiguration) (StoreConfiguration, error) {
	if c.DurableAdmission != nil {
		copy := *c.DurableAdmission
		policy, err := copy.Policy.WithPasswordResetRequestCaptcha()
		if err != nil {
			return StoreConfiguration{}, invalidPasswordResetCaptcha()
		}
		copy.Policy = policy
		c.DurableAdmission = &copy
		return c, nil
	}
	policy, err := c.Velocity.Native.Policy.WithPasswordResetRequestCaptcha()
	if err != nil {
		return StoreConfiguration{}, invalidPasswordResetCaptcha()
	}
	c.Velocity.Native.Policy = policy
	return c, nil
}

func (c PasswordResetCaptchaConfiguration) compose(policy risk.Policy, signup *PasswordSignupCaptchaConfiguration) (passwordpg.ResetRequestCaptchaConfig, error) {
	var zero passwordpg.ResetRequestCaptchaConfig
	selection, err := policy.Admit("identity.password.reset-request")
	if err != nil || c.ManagedSite != nil {
		return zero, invalidPasswordResetCaptcha()
	}
	issuer, custody, err := bindReferenceResetCaptcha(c.Replay, c.Issuer, policy)
	if err != nil {
		return zero, err
	}
	if signup != nil && !c.sharesStorageWith(*signup, policy, custody, selection.PolicyVersion) {
		return zero, invalidPasswordResetCaptcha()
	}
	repository, err := riskpg.NewRepository(riskpg.Config{
		Schema: c.Schema, PolicyVersion: selection.PolicyVersion, EvidenceKeys: issuer.Keys,
		EnvelopeKeys: c.EnvelopeKeys, CurrentEnvelopeKey: c.CurrentEnvelopeKey,
		CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true,
	})
	if err != nil {
		return zero, invalidPasswordResetCaptcha()
	}
	return passwordpg.ResetRequestCaptchaConfig{ConfigurationID: c.ConfigurationID, Repository: repository, Issuer: issuer}, nil
}

func bindReferenceResetCaptcha(replay risk.CaptchaReplayPolicyConfig, issuer risk.CaptchaEvidenceIssuerConfig, policy risk.Policy) (risk.CaptchaEvidenceIssuerConfig, risk.CaptchaEvidenceCustody, error) {
	if replay.Policy != (risk.Policy{}) || issuer.Replay != (risk.CaptchaReplayPolicy{}) || issuer.Executor != nil {
		return risk.CaptchaEvidenceIssuerConfig{}, risk.CaptchaEvidenceCustody{}, invalidPasswordResetCaptcha()
	}
	replay.Policy = policy
	var err error
	issuer.Replay, err = risk.NewCaptchaReplayPolicy(replay)
	if err != nil {
		return risk.CaptchaEvidenceIssuerConfig{}, risk.CaptchaEvidenceCustody{}, invalidPasswordResetCaptcha()
	}
	custody, err := risk.NewCaptchaEvidenceCustody(issuer)
	if err != nil {
		return risk.CaptchaEvidenceIssuerConfig{}, risk.CaptchaEvidenceCustody{}, invalidPasswordResetCaptcha()
	}
	return issuer, custody, nil
}

func (c PasswordResetCaptchaConfiguration) sharesStorageWith(signup PasswordSignupCaptchaConfiguration, policy risk.Policy, reset risk.CaptchaEvidenceCustody, version uint64) bool {
	// A shared evidence schema either follows the managed site on every route
	// or on none; one route must not bypass the committed verifier revision.
	if c.Schema != signup.Schema || c.CurrentEnvelopeKey != signup.CurrentEnvelopeKey || len(c.EnvelopeKeys) != len(signup.EnvelopeKeys) || !managedSiteMatches(&signup, PasswordSignupCaptchaConfiguration(c)) {
		return false
	}
	for id, key := range c.EnvelopeKeys {
		if peer, ok := signup.EnvelopeKeys[id]; !ok || subtle.ConstantTimeCompare(key, peer) != 1 {
			return false
		}
	}
	_, peer, err := bindReferenceResetCaptcha(signup.Replay, signup.Issuer, policy)
	if err != nil || reset.ValidateConfiguration(version, signup.Issuer.Keys) != nil {
		return false
	}
	a, err := reset.ReplayKeyCustody()
	b, peerErr := peer.ReplayKeyCustody()
	// Actions and callback configuration may differ, but a provider token
	// must not gain a separate durable replay identity on the other route.
	return err == nil && peerErr == nil && a.Provider == b.Provider && a.Site == b.Site &&
		a.APIProfile == b.APIProfile && a.ConfigurationVersion == b.ConfigurationVersion && slices.Equal(a.Keys, b.Keys)
}

func invalidPasswordResetCaptcha() error {
	return identity.InvalidInputError{Field: "reference_password_reset_captcha"}
}
