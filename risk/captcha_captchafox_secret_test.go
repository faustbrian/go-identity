package risk

import (
	"context"
	"slices"
	"testing"
	"time"
)

func captchafoxSecretFixture(t *testing.T) (CaptchaEvidenceIssuerConfig, CaptchaSecretVerifierProfile) {
	t.Helper()
	c, p := turnstileSecretFixture(t)
	r := c.Replay.state.config
	r.Provider, r.APIProfile = "captchafox", "siteverify/free"
	var err error
	c.Replay, err = NewCaptchaReplayPolicy(r)
	if err != nil {
		t.Fatal(err)
	}
	c.API, c.Version, c.Tier = "siteverify", "2026-08-11", "free"
	c.Capabilities.Action, c.ExpectedAction, c.ChallengeMaxAge = false, "", 5*time.Minute
	p.Provider, p.APIProfile, p.API, p.Version, p.Tier = r.Provider, r.APIProfile, c.API, c.Version, c.Tier
	p.Endpoint, p.ExpectedAction, p.ChallengeMaxAge = "https://api.captchafox.com/siteverify", "", c.ChallengeMaxAge
	p.ExpectedCData = CaptchaString{}
	return c, p
}

func TestCaptchaFoxSecretVerifierHasExactAbsentActionScoreAndCData(t *testing.T) {
	c, p := captchafoxSecretFixture(t)
	bind := func(profile CaptchaSecretVerifierProfile, secret string) CaptchaSecretVerifier {
		bound, err := c.Keys[0].BindCaptchaSecretVerifier(&secretFixtureOwner{profile, []byte(secret), func(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
			t.Error("static credential admission performed provider IO")
			return CaptchaObservation{}, ErrEvidenceUnavailable
		}})
		if err != nil {
			t.Fatal("actual CaptchaFox selected owner rejected", err)
		}
		return bound
	}
	c.SecretVerifier = bind(p, "synthetic-current-captchafox-secret")
	current, err := NewCaptchaEvidenceCustody(c)
	if err != nil {
		t.Fatal(err)
	}
	nextConfig := c
	nextConfig.SecretVerifier = bind(p, "synthetic-next-captchafox-secret")
	next, err := NewCaptchaEvidenceCustody(nextConfig)
	if err != nil || current.ValidateProviderSecretRotation(next) != nil {
		t.Fatal("genuine CaptchaFox credential-only successor rejected", err)
	}
	changedProfile := p
	changedProfile.Hostnames = []string{"other.example.com"}
	changed := c
	changed.Hostnames = changedProfile.Hostnames
	changed.SecretVerifier = bind(changedProfile, "synthetic-next-captchafox-secret")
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
			t.Fatal("CaptchaFox invented unsupported provider capability")
		}
	}
	for _, change := range []func(*CaptchaSecretVerifierProfile){
		func(p *CaptchaSecretVerifierProfile) { p.Endpoint = "https://other.invalid/siteverify" },
		func(p *CaptchaSecretVerifierProfile) { p.Tier = "enterprise" },
		func(p *CaptchaSecretVerifierProfile) { p.ExpectedAction = "signin" },
		func(p *CaptchaSecretVerifierProfile) { p.ExpectedCData.Available = true },
		func(p *CaptchaSecretVerifierProfile) { p.ChallengeMaxAge = 5*time.Minute + time.Nanosecond },
		func(p *CaptchaSecretVerifierProfile) { p.Hostnames = []string{"*.example.com"} },
	} {
		profile := p
		change(&profile)
		if _, err := c.Keys[0].NewCaptchaProviderCredential(profile, []byte("synthetic-next-captchafox-secret")); err == nil {
			t.Fatal("unselected CaptchaFox profile accepted")
		}
	}
}

func TestHCaptchaSecretProfileRetainsOriginalBindingFields(t *testing.T) {
	tConfig, p := hcaptchaSecretFixture(t)
	credential, err := tConfig.Keys[0].NewCaptchaProviderCredential(p, []byte("synthetic-hcaptcha-secret"))
	if err != nil {
		t.Fatal(err)
	}
	legacy := []string{p.Provider, p.Site, p.APIProfile, p.ConfigurationVersion, p.API, p.Version, p.Tier, p.Endpoint, p.UserAgent, "4096", "", "8192", "4", "60000000000", "120000000000", "1000000000", "1", "example.com"}
	if !slices.Equal(p.fields(), legacy) || credential.state == nil {
		t.Fatal("adding CaptchaFox reassigned existing hCaptcha credential fields")
	}
}
