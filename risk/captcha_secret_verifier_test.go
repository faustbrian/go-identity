package risk

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

type secretFixtureOwner struct {
	profile CaptchaSecretVerifierProfile
	secret  []byte
	verify  func(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error)
}

func (o *secretFixtureOwner) CaptchaSecretCredential(key EvidenceKey) (CaptchaProviderCredential, error) {
	return key.NewCaptchaProviderCredential(o.profile, o.secret)
}
func (o *secretFixtureOwner) Observe(ctx context.Context, request CaptchaVerificationRequest) (CaptchaObservation, error) {
	return o.verify(ctx, request)
}

func secretVerifierFixture(t *testing.T, now *time.Time, executor CaptchaEvidenceExecutor) (CaptchaEvidenceIssuerConfig, CaptchaSecretVerifierProfile) {
	t.Helper()
	c := captchaIssuerConfig(t, now, executor)
	r := c.Replay.state.config
	r.Provider, r.APIProfile = "recaptcha", "classic_siteverify/v3"
	var err error
	c.Replay, err = NewCaptchaReplayPolicy(r)
	if err != nil {
		t.Fatal(err)
	}
	c.API, c.Version, c.Tier = "classic_siteverify", "v3", "standard"
	c.Capabilities = CaptchaCapabilities{Hostname: true, Action: true, Score: true, ChallengeTime: true}
	c.Hostnames, c.Origins, c.ExpectedAction = []string{"example.com"}, nil, "account/signup"
	c.ChallengeMaxAge, c.Lifetime, c.Timeout = time.Minute, time.Minute, time.Second
	c.Verify = nil
	p := CaptchaSecretVerifierProfile{Provider: r.Provider, Site: r.Site, APIProfile: r.APIProfile, ConfigurationVersion: r.ConfigurationVersion, API: c.API, Version: c.Version, Tier: c.Tier, Endpoint: "https://www.google.com/recaptcha/api/siteverify", UserAgent: "golib-synthetic", ResponseBytes: 4096, Hostnames: c.Hostnames, ExpectedAction: c.ExpectedAction, MaxTokenBytes: r.MaxTokenBytes, MaxConcurrent: 4, Lifetime: c.Lifetime, ChallengeMaxAge: c.ChallengeMaxAge, Timeout: c.Timeout}
	return c, p
}

func TestCaptchaSecretVerifierOwnsCredentialAndCallbackTogether(t *testing.T) {
	now := testContext().Now
	var prepared PreparedCaptchaEvidence
	executor := captchaExecutor{resolve: captchaMissing, execute: func(_ context.Context, issue CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
		prepared = issue.Prepared()
		record, err := issue.Materialize(now)
		if err != nil {
			return CaptchaEvidenceExecution{}, err
		}
		return NewCaptchaEvidenceExecution(issue.Intent(), EvidenceCommitted, record)
	}}
	c, profile := secretVerifierFixture(t, &now, executor)
	verify := func(_ context.Context, r CaptchaVerificationRequest) (CaptchaObservation, error) {
		return CaptchaObservation{Flow: r.Flow, CommandID: r.CommandID, Provider: profile.Provider, Site: profile.Site, APIProfile: profile.APIProfile, ConfigurationVersion: profile.ConfigurationVersion, API: profile.API, Version: profile.Version, Tier: profile.Tier, Outcome: CaptchaSolved, Hostname: CaptchaString{Available: true, Value: profile.Hostnames[0]}, Action: CaptchaString{Available: true, Value: profile.ExpectedAction}, ScoreAvailable: true, Score: 0.9, ChallengeTime: now.Add(-time.Second), ObservedAt: now, ExpiresAt: now.Add(time.Minute)}, nil
	}
	old, err := c.Keys[0].BindCaptchaSecretVerifier(&secretFixtureOwner{profile, []byte("synthetic-old-provider-secret"), verify})
	if err != nil {
		t.Fatal(err)
	}
	next, err := c.Keys[0].BindCaptchaSecretVerifier(&secretFixtureOwner{profile, []byte("synthetic-next-provider-secret"), verify})
	if err != nil {
		t.Fatal(err)
	}
	c.SecretVerifier = old
	oldCustody, err := NewCaptchaEvidenceCustody(c)
	if err != nil {
		t.Fatal(err)
	}
	oldIssuer, err := NewCaptchaEvidenceIssuer(c)
	if err != nil {
		t.Fatal(err)
	}
	nextConfig := c
	nextConfig.SecretVerifier = next
	nextCustody, err := NewCaptchaEvidenceCustody(nextConfig)
	if err != nil {
		t.Fatal(err)
	}
	if oldCustody.ValidateProviderSecretRotation(nextCustody) != nil {
		t.Fatal("genuine immutable credential successor rejected")
	}
	if oldCustody.ValidateProviderSecretRotation(oldCustody) == nil {
		t.Fatal("same credential called rotation")
	}
	intent, err := oldIssuer.Prepare(captchaRequest(t), []byte("synthetic-provider-token"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := oldIssuer.Issue(context.Background(), intent, []byte("synthetic-provider-token"))
	if err != nil || result.Outcome != EvidenceCommitted {
		t.Fatal("bound secret verifier did not issue", err)
	}
	if _, err := oldCustody.RestoreCaptchaIssue(prepared); err != nil {
		t.Fatal(err)
	}
	if _, err := nextCustody.RestoreCaptchaIssue(prepared); err == nil {
		t.Fatal("old proof restored after actual credential rotation")
	}
	if nextCustody.ValidateVerifierIntent(intent) == nil {
		t.Fatal("old incoming verifier accepted by new credential custody")
	}
	crossed := c
	crossed.Verify = verify
	if _, err := NewCaptchaEvidenceIssuer(crossed); err == nil {
		t.Fatal("free callback could override owner-bound verifier")
	}
	for _, value := range []any{old, next, profile} {
		if strings.Contains(fmt.Sprintf("%#v", value), "provider-secret") {
			t.Fatal("credential disclosed in diagnostics")
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("secret verifier custody serialized")
		}
	}
}
