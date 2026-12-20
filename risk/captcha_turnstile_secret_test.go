package risk

import (
	"context"
	"slices"
	"testing"
	"time"
)

func turnstileSecretFixture(t *testing.T) (CaptchaEvidenceIssuerConfig, CaptchaSecretVerifierProfile) {
	t.Helper()
	now := testContext().Now
	c, p := secretVerifierFixture(t, &now, captchaExecutor{resolve: captchaMissing})
	r := c.Replay.state.config
	r.Provider, r.APIProfile = "turnstile", "siteverify/v0"
	var err error
	c.Replay, err = NewCaptchaReplayPolicy(r)
	if err != nil {
		t.Fatal(err)
	}
	c.API, c.Version, c.Tier = "siteverify", "v0", "free"
	c.Capabilities.Score = false
	c.ExpectedAction, c.ChallengeMaxAge = "account-signin", 5*time.Minute
	p.Provider, p.APIProfile, p.API, p.Version, p.Tier = r.Provider, r.APIProfile, c.API, c.Version, c.Tier
	p.Endpoint = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	p.ExpectedAction, p.ChallengeMaxAge = c.ExpectedAction, c.ChallengeMaxAge
	p.ExpectedCData = CaptchaString{Available: true, Value: "synthetic-bound-cdata"}
	return c, p
}

func TestTurnstileSecretVerifierPreservesExactNoScoreProfileAndCData(t *testing.T) {
	c, p := turnstileSecretFixture(t)
	owner := func(profile CaptchaSecretVerifierProfile, secret string) CaptchaSecretVerifier {
		bound, err := c.Keys[0].BindCaptchaSecretVerifier(&secretFixtureOwner{profile, []byte(secret), func(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error) {
			t.Error("static custody construction performed provider IO")
			return CaptchaObservation{}, ErrEvidenceUnavailable
		}})
		if err != nil {
			t.Fatal("Turnstile actual owner projection rejected", err)
		}
		return bound
	}
	c.SecretVerifier = owner(p, "synthetic-old-turnstile-secret")
	current, err := NewCaptchaEvidenceCustody(c)
	if err != nil {
		t.Fatal(err)
	}
	nextConfig := c
	nextConfig.SecretVerifier = owner(p, "synthetic-next-turnstile-secret")
	next, err := NewCaptchaEvidenceCustody(nextConfig)
	if err != nil || current.ValidateProviderSecretRotation(next) != nil {
		t.Fatal("actual Turnstile credential successor rejected", err)
	}
	for _, change := range []func(*CaptchaSecretVerifierProfile){
		func(p *CaptchaSecretVerifierProfile) { p.ExpectedCData.Value = "other-cdata" },
		func(p *CaptchaSecretVerifierProfile) { p.ExpectedCData = CaptchaString{} },
		func(p *CaptchaSecretVerifierProfile) { p.ExpectedAction = "other-action" },
	} {
		profile := p
		change(&profile)
		changed := c
		changed.ExpectedAction = profile.ExpectedAction
		changed.SecretVerifier = owner(profile, "synthetic-next-turnstile-secret")
		custody, err := NewCaptchaEvidenceCustody(changed)
		if err != nil || current.ValidateProviderSecretRotation(custody) == nil {
			t.Fatal("changed Turnstile binding called credential-only rotation", err)
		}
	}
	withScore := c
	withScore.Capabilities.Score = true
	if _, err := NewCaptchaEvidenceCustody(withScore); err == nil {
		t.Fatal("Turnstile fabricated score capability")
	}
	for _, change := range []func(*CaptchaSecretVerifierProfile){
		func(p *CaptchaSecretVerifierProfile) { p.Endpoint = "https://other.invalid/siteverify" },
		func(p *CaptchaSecretVerifierProfile) { p.Tier = "enterprise" },
		func(p *CaptchaSecretVerifierProfile) { p.ExpectedAction = "account/signin" },
		func(p *CaptchaSecretVerifierProfile) { p.ChallengeMaxAge = 5*time.Minute + time.Nanosecond },
		func(p *CaptchaSecretVerifierProfile) { p.ExpectedCData.Value = "invalid/cdata" },
	} {
		profile := p
		change(&profile)
		if _, err := c.Keys[0].NewCaptchaProviderCredential(profile, []byte("synthetic-next-turnstile-secret")); err == nil {
			t.Fatal("unselected Turnstile profile accepted")
		}
	}
}

func TestRecaptchaSecretProfileRetainsOriginalBindingFields(t *testing.T) {
	now := testContext().Now
	c, p := secretVerifierFixture(t, &now, captchaExecutor{resolve: captchaMissing})
	credential, err := c.Keys[0].NewCaptchaProviderCredential(p, []byte("synthetic-recaptcha-secret"))
	if err != nil {
		t.Fatal(err)
	}
	// This is the original selected reCAPTCHA-v3 field encoding. Adding another
	// provider must not reassign existing persisted verifier commitments.
	legacy := []string{p.Provider, p.Site, p.APIProfile, p.ConfigurationVersion, p.API, p.Version, p.Tier, p.Endpoint, p.UserAgent, "4096", p.ExpectedAction, "8192", "4", "60000000000", "60000000000", "1000000000", "1", "example.com"}
	if !slices.Equal(p.fields(), legacy) || credential.state == nil {
		t.Fatal("reCAPTCHA selected binding fields changed")
	}
}
