package hcaptcha

import "github.com/faustbrian/go-identity/risk"

// SecretVerifier opts this actual immutable Publisher/Pro Client into the
// existing native credential selection. Its Observe method and credential
// custody come from the same owner, not a separately supplied callback or
// claimed version. Binding performs no provider IO and borrows existing
// evidence-key custody; it does not provision provider or replay keys.
func (c *Client) SecretVerifier(key risk.EvidenceKey) (risk.CaptchaSecretVerifier, error) {
	return key.BindCaptchaSecretVerifier(c)
}

// CaptchaSecretCredential is the trusted same-owner core bridge, not evidence
// or mutation permission. It projects this Client's actual immutable profile
// and borrows its bounded owned credential for synchronous pure core work under
// the existing lifecycle lock. No raw secret copy, callback or IO escapes the
// lock, and a closed/draining Client cannot acquire fresh custody.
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
