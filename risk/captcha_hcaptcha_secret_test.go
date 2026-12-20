package risk

import (
	"context"
	"slices"
	"testing"
	"time"
)

func hcaptchaSecretFixture(t *testing.T) (CaptchaEvidenceIssuerConfig, CaptchaSecretVerifierProfile) {
	t.Helper()
	c, p := turnstileSecretFixture(t)
	r := c.Replay.state.config
	r.Provider, r.APIProfile = "hcaptcha", "siteverify/publisher_pro"
	var err error
	c.Replay, err = NewCaptchaReplayPolicy(r)
	if err != nil {
		t.Fatal(err)
	}
	c.API, c.Version, c.Tier = "siteverify", "2026-08-11", "publisher_pro"
	c.Capabilities.Action, c.ExpectedAction, c.ChallengeMaxAge = false, "", 2*time.Minute
	p.Provider, p.APIProfile, p.API, p.Version, p.Tier = r.Provider, r.APIProfile, c.API, c.Version, c.Tier
	p.Endpoint, p.ExpectedAction, p.ChallengeMaxAge = "https://api.hcaptcha.com/siteverify", "", c.ChallengeMaxAge
	p.ExpectedCData = CaptchaString{}
	return c, p
}

func TestHCaptchaSecretVerifierHasExactAbsentActionScoreAndCData(t *testing.T) {
	c, p := hcaptchaSecretFixture(t)
	bind := func(profile CaptchaSecretVerifierProfile, secret string) CaptchaSecretVerifier {
		bound, err := c.Keys[0].BindCaptchaSecretVerifier(&secretFixtureOwner{profile, []byte(secret), func(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
			t.Error("static credential admission performed provider IO")
			return CaptchaObservation{}, ErrEvidenceUnavailable
		}})
		if err != nil {
			t.Fatal("actual hCaptcha selected owner rejected", err)
		}
		return bound
	}
	c.SecretVerifier = bind(p, "synthetic-current-hcaptcha-secret")
	current, err := NewCaptchaEvidenceCustody(c)
	if err != nil {
		t.Fatal(err)
	}
	nextConfig := c
	nextConfig.SecretVerifier = bind(p, "synthetic-next-hcaptcha-secret")
	next, err := NewCaptchaEvidenceCustody(nextConfig)
	if err != nil || current.ValidateProviderSecretRotation(next) != nil {
		t.Fatal("genuine hCaptcha credential-only successor rejected", err)
	}
	changedProfile := p
	changedProfile.Hostnames = []string{"other.example.com"}
	changed := c
	changed.Hostnames = changedProfile.Hostnames
	changed.SecretVerifier = bind(changedProfile, "synthetic-next-hcaptcha-secret")
	foreign, err := NewCaptchaEvidenceCustody(changed)
	if err != nil || current.ValidateProviderSecretRotation(foreign) == nil {
		t.Fatal("changed hostname called credential-only rotation", err)
	}
	for _, change := range []func(*CaptchaEvidenceIssuerConfig){
		func(c *CaptchaEvidenceIssuerConfig) { c.Capabilities.Score = true },
		func(c *CaptchaEvidenceIssuerConfig) { c.Capabilities.Action, c.ExpectedAction = true, "signin" },
	} {
		unsupported := c
		change(&unsupported)
		if _, err := NewCaptchaEvidenceCustody(unsupported); err == nil {
			t.Fatal("hCaptcha invented unsupported provider capability")
		}
	}
	for _, change := range []func(*CaptchaSecretVerifierProfile){
		func(p *CaptchaSecretVerifierProfile) { p.Endpoint = "https://other.invalid/siteverify" },
		func(p *CaptchaSecretVerifierProfile) { p.Tier = "enterprise" },
		func(p *CaptchaSecretVerifierProfile) { p.ExpectedAction = "signin" },
		func(p *CaptchaSecretVerifierProfile) { p.ExpectedCData.Available = true },
		func(p *CaptchaSecretVerifierProfile) { p.ChallengeMaxAge = 2*time.Minute + time.Nanosecond },
		func(p *CaptchaSecretVerifierProfile) { p.Hostnames = []string{"not-provided"} },
	} {
		profile := p
		change(&profile)
		if _, err := c.Keys[0].NewCaptchaProviderCredential(profile, []byte("synthetic-next-hcaptcha-secret")); err == nil {
			t.Fatal("unselected hCaptcha profile accepted")
		}
	}
}

func TestTurnstileSecretProfileRetainsOriginalBindingFields(t *testing.T) {
	c, p := turnstileSecretFixture(t)
	credential, err := c.Keys[0].NewCaptchaProviderCredential(p, []byte("synthetic-turnstile-secret"))
	if err != nil {
		t.Fatal(err)
	}
	legacy := []string{p.Provider, p.Site, p.APIProfile, p.ConfigurationVersion, p.API, p.Version, p.Tier, p.Endpoint, p.UserAgent, "4096", p.ExpectedAction, "8192", "4", "60000000000", "300000000000", "1000000000", "1", "example.com", "true", "synthetic-bound-cdata"}
	if !slices.Equal(p.fields(), legacy) || credential.state == nil {
		t.Fatal("adding hCaptcha reassigned existing Turnstile credential fields")
	}
}
