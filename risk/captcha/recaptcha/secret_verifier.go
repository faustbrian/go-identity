package recaptcha

import (
	"bytes"

	"github.com/faustbrian/go-identity/risk"
)

// SecretVerifier opts this actual immutable Client into managed native provider
// credential selection. Its Observe method and credential custody come from the
// same owner; no separate callback, claimed version or caller digest is accepted.
// It performs no provider IO and borrows existing evidence-key custody. Close
// retains its existing cancellation/drain semantics; this handle owns no reload
// registry and cannot provision or revoke a credential in the provider account.
func (c *Client) SecretVerifier(key risk.EvidenceKey) (risk.CaptchaSecretVerifier, error) {
	return key.BindCaptchaSecretVerifier(c)
}

// CaptchaSecretCredential is the trusted core bridge, not public evidence. It
// projects the Client's OWN copied credential/profile under its lifecycle lock,
// then computes bounded native identity without retaining or exposing the copy.
// A closed/draining Client cannot acquire fresh custody. No callback runs locked.
func (c *Client) CaptchaSecretCredential(key risk.EvidenceKey) (risk.CaptchaProviderCredential, error) {
	if c == nil || c.wire == nil {
		return risk.CaptchaProviderCredential{}, risk.ErrInvalidPolicy
	}
	w := c.wire
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return risk.CaptchaProviderCredential{}, risk.ErrInvalidPolicy
	}
	secret := bytes.Clone(w.secret)
	p := w.config.Profile
	profile := risk.CaptchaSecretVerifierProfile{Provider: p.Provider, Site: p.SiteKey, APIProfile: p.APIProfile, ConfigurationVersion: p.ConfigurationVersion, API: p.API, Version: p.Version, Tier: p.Tier, Endpoint: w.config.Endpoint, UserAgent: w.config.UserAgent, ResponseBytes: w.config.ResponseBytes, Hostnames: p.Hostnames, ExpectedAction: p.ExpectedAction, MaxTokenBytes: p.MaxTokenBytes, MaxConcurrent: p.MaxConcurrent, Lifetime: p.Lifetime, ChallengeMaxAge: p.ChallengeMaxAge, Timeout: p.Timeout}
	w.mu.Unlock()
	defer clear(secret)
	return key.NewCaptchaProviderCredential(profile, secret)
}
