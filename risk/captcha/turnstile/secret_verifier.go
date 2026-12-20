package turnstile

import "github.com/faustbrian/go-identity/risk"

// SecretVerifier opts this actual immutable Client into the existing managed
// native credential selection. Its Observe method and credential custody come
// from the same owner, not a separately supplied callback or claimed version.
// Binding performs no provider IO and borrows existing evidence-key custody.
// It neither provisions provider credentials nor rotates replay HMAC keys.
func (c *Client) SecretVerifier(key risk.EvidenceKey) (risk.CaptchaSecretVerifier, error) {
	return key.BindCaptchaSecretVerifier(c)
}

// CaptchaSecretCredential is the trusted same-owner core bridge, not evidence
// or mutation permission. It snapshots this Client's OWN copied credential and
// exact profile, including optional cdata, under the existing lifecycle lock.
// It borrows the bounded owned credential only for the synchronous pure core
// projection; no secret copy, callback or IO escapes the lock. A closed/draining
// Client cannot acquire fresh custody.
func (c *Client) CaptchaSecretCredential(key risk.EvidenceKey) (risk.CaptchaProviderCredential, error) {
	if c == nil || c.wire == nil {
		return risk.CaptchaProviderCredential{}, risk.ErrInvalidPolicy
	}
	w := c.wire
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return risk.CaptchaProviderCredential{}, risk.ErrInvalidPolicy
	}
	p := w.config.Profile
	profile := risk.CaptchaSecretVerifierProfile{
		Provider: p.Provider, Site: p.SiteKey, APIProfile: p.APIProfile, ConfigurationVersion: p.ConfigurationVersion,
		API: p.API, Version: p.Version, Tier: p.Tier,
		Endpoint: w.config.Endpoint, UserAgent: w.config.UserAgent, ResponseBytes: w.config.ResponseBytes,
		Hostnames: p.Hostnames, ExpectedAction: p.ExpectedAction, ExpectedCData: risk.CaptchaString{Available: p.ExpectedCData.Available, Value: p.ExpectedCData.Value},
		MaxTokenBytes: p.MaxTokenBytes, MaxConcurrent: p.MaxConcurrent,
		Lifetime: p.Lifetime, ChallengeMaxAge: p.ChallengeMaxAge, Timeout: p.Timeout,
	}
	return key.NewCaptchaProviderCredential(profile, w.secret)
}
