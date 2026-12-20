package recaptcha_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

type secretLeafExecutor struct{ now time.Time }

func (s secretLeafExecutor) Resolve(_ context.Context, i risk.CaptchaEvidenceIntent) (risk.CaptchaEvidenceExecution, error) {
	return risk.NewCaptchaEvidenceExecution(i, risk.EvidenceMissing, risk.CaptchaEvidenceRecord{})
}
func (s secretLeafExecutor) Execute(_ context.Context, i risk.CaptchaEvidenceIssue) (risk.CaptchaEvidenceExecution, error) {
	r, err := i.Materialize(s.now)
	if err != nil {
		return risk.CaptchaEvidenceExecution{}, err
	}
	return risk.NewCaptchaEvidenceExecution(i.Intent(), risk.EvidenceCommitted, r)
}

func TestRecaptchaSecretVerifierBindsActualImmutableOwner(t *testing.T) {
	cfg := config()
	calls := 0
	provider := client(t, cfg, func(r *http.Request) (*http.Response, error) {
		calls++
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.PostForm.Get("secret") != "synthetic-provider-secret" {
			t.Error("owner credential changed outside validated construction")
		}
		return response(r, validBody), nil
	})
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := provider.SecretVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatal("credential binding performed provider IO")
	}
	// The application slice is no longer credential authority after New.
	for i := range cfg.Secret {
		cfg.Secret[i] = 'x'
	}
	again, err := provider.SecretVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	policy := secretLeafPolicy(t)
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x43}, 32))
	if err != nil {
		t.Fatal(err)
	}
	replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: cfg.Profile.Provider, Site: cfg.Profile.SiteKey, APIProfile: cfg.Profile.APIProfile, ConfigurationVersion: cfg.Profile.ConfigurationVersion, MaxTokenBytes: cfg.Profile.MaxTokenBytes, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	issuerConfig := risk.CaptchaEvidenceIssuerConfig{Replay: replay, API: cfg.Profile.API, Version: cfg.Profile.Version, Tier: cfg.Profile.Tier, Capabilities: risk.CaptchaCapabilities{Hostname: true, Action: true, Score: true, ChallengeTime: true}, Hostnames: cfg.Profile.Hostnames, ExpectedAction: cfg.Profile.ExpectedAction, Lifetime: cfg.Profile.Lifetime, ChallengeMaxAge: cfg.Profile.ChallengeMaxAge, Timeout: cfg.Profile.Timeout, Clock: func() time.Time { return now }, Keys: []risk.EvidenceKey{key}, Executor: secretLeafExecutor{now}, SecretVerifier: bound}
	current, err := risk.NewCaptchaEvidenceCustody(issuerConfig)
	if err != nil {
		t.Fatal(err)
	}
	copyConfig := issuerConfig
	copyConfig.SecretVerifier = again
	copyCustody, err := risk.NewCaptchaEvidenceCustody(copyConfig)
	if err != nil {
		t.Fatal(err)
	}
	if current.ValidateProviderSecretRotation(copyCustody) == nil {
		t.Fatal("same owned credential relabeled as rotation")
	}
	issuer, err := risk.NewCaptchaEvidenceIssuer(issuerConfig)
	if err != nil {
		t.Fatal(err)
	}
	request := input(t)
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: request.CommandID, Flow: request.Flow}, request.Token)
	if err != nil {
		t.Fatal(err)
	}
	result, err := issuer.Issue(context.Background(), intent, request.Token)
	if err != nil || result.Outcome != risk.EvidenceCommitted || calls != 1 {
		t.Fatal("owner-bound actual provider path", err, result.Outcome, calls)
	}
	if err := provider.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.SecretVerifier(key); err == nil {
		t.Fatal("closed/drained credential acquired new custody")
	}
}

func secretLeafPolicy(t *testing.T) risk.Policy {
	t.Helper()
	profiles := []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2},
	}
	for i := range profiles {
		profiles[i].RequiredSignals = []string{"captcha", "status", "velocity"}
	}
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: profiles})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestRecaptchaSecretVerifierConcurrentCloseHasNoFreshCustodyOrIO(t *testing.T) {
	provider := client(t, config(), func(r *http.Request) (*http.Response, error) {
		t.Error("credential binding or Close performed provider IO")
		return response(r, validBody), nil
	})
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 8)
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			<-start
			_, err := provider.SecretVerifier(key)
			results <- err
		})
	}
	close(start)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := provider.Close(ctx); err != nil {
		t.Fatal(err)
	}
	readers.Wait()
	close(results)
	for err := range results {
		if err != nil && !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("unexpected concurrent binding outcome", err)
		}
	}
	if _, err := provider.SecretVerifier(key); !errors.Is(err, risk.ErrInvalidPolicy) {
		t.Fatal("closed owner acquired fresh credential custody", err)
	}
}
