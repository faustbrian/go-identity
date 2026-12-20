package postgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func secretNativePolicy(t *testing.T) risk.Policy {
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

type secretNativeOwner struct {
	profile risk.CaptchaSecretVerifierProfile
	secret  []byte
}

func (s *secretNativeOwner) CaptchaSecretCredential(k risk.EvidenceKey) (risk.CaptchaProviderCredential, error) {
	return k.NewCaptchaProviderCredential(s.profile, s.secret)
}
func (*secretNativeOwner) Observe(context.Context, risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
	return risk.CaptchaObservation{}, risk.ErrEvidenceUnavailable
}

func secretNativeConfiguration(t *testing.T) (*CaptchaSiteAuthority, risk.EvidenceKey, risk.CaptchaSecretVerifierProfile, risk.CaptchaEvidenceIssuerConfig, risk.CaptchaEvidenceIssuerConfig) {
	t.Helper()
	a := siteAuthorityConfig()
	a.Provider, a.APIProfile, a.ConfigurationVersion, a.PolicyVersion = "recaptcha", "classic_siteverify/v3", "fixture-v1", 3
	site, err := NewCaptchaSiteAuthority(a)
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x43}, 32))
	if err != nil {
		t.Fatal(err)
	}
	policy := secretNativePolicy(t)
	replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: a.Provider, Site: a.Site, APIProfile: a.APIProfile, ConfigurationVersion: a.ConfigurationVersion, MaxTokenBytes: 2048, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	p := risk.CaptchaSecretVerifierProfile{Provider: a.Provider, Site: a.Site, APIProfile: a.APIProfile, ConfigurationVersion: a.ConfigurationVersion, API: "classic_siteverify", Version: "v3", Tier: "standard", Endpoint: "https://www.google.com/recaptcha/api/siteverify", UserAgent: "golib-synthetic", ResponseBytes: 4096, Hostnames: []string{"example.com"}, ExpectedAction: "account/signin", MaxTokenBytes: 2048, MaxConcurrent: 4, Lifetime: time.Minute, ChallengeMaxAge: time.Minute, Timeout: time.Second}
	old, err := key.BindCaptchaSecretVerifier(&secretNativeOwner{p, []byte("synthetic-old-provider-secret")})
	if err != nil {
		t.Fatal(err)
	}
	next, err := key.BindCaptchaSecretVerifier(&secretNativeOwner{p, []byte("synthetic-next-provider-secret")})
	if err != nil {
		t.Fatal(err)
	}
	c := risk.CaptchaEvidenceIssuerConfig{Replay: replay, API: p.API, Version: p.Version, Tier: p.Tier, Capabilities: risk.CaptchaCapabilities{Hostname: true, Action: true, Score: true, ChallengeTime: true}, Hostnames: p.Hostnames, ExpectedAction: p.ExpectedAction, Lifetime: p.Lifetime, ChallengeMaxAge: p.ChallengeMaxAge, Timeout: p.Timeout, Clock: time.Now, Keys: []risk.EvidenceKey{key}, Executor: &captchaCapture{}, SecretVerifier: old}
	n := c
	n.SecretVerifier = next
	return site, key, p, c, n
}

func TestCaptchaSecretRotationRequiresExactCredentialSuccessorAndOriginalWork(t *testing.T) {
	site, key, _, oldConfig, nextConfig := secretNativeConfiguration(t)
	old, err := risk.NewCaptchaEvidenceCustody(oldConfig)
	if err != nil {
		t.Fatal(err)
	}
	next, err := risk.NewCaptchaEvidenceCustody(nextConfig)
	if err != nil {
		t.Fatal(err)
	}
	c := CaptchaSiteSecretRotationConfig{Authority: site, Current: old, Next: next, EvidenceKeys: []risk.EvidenceKey{key}}
	rotation, err := NewCaptchaSiteSecretRotation(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCaptchaSiteConfigurationChange(CaptchaSiteConfigurationChangeConfig{Authority: site, Current: old, Next: next, EvidenceKeys: []risk.EvidenceKey{key}}); err == nil {
		t.Fatal("credential rotation mislabeled configuration change")
	}
	same := c
	same.Next = old
	if _, err := NewCaptchaSiteSecretRotation(same); err == nil {
		t.Fatal("same credential called rotated")
	}
	op := identity.CaptchaSiteSecretRotateOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: site.config.TenantID, ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: string(site.config.SiteID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: site.config.PolicyID, PolicyVersion: 3}
	command, err := rotation.PrepareRotation(b, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotation.ApplyFeature(context.Background(), kernel.Work{}, command); err == nil {
		t.Fatal("provider credential selected outside original Work")
	}
	foreign := b
	foreign.TenantID = "BgYGBgYGBgYGBgYGBgYGBg"
	if _, err := rotation.PrepareRotation(foreign, 1); err == nil {
		t.Fatal("foreign site selected provider secret")
	}
}

func TestCaptchaSecretRotationHasExplicitForwardSchemaAndGenesis(t *testing.T) {
	site, key, _, a, b := secretNativeConfiguration(t)
	current, _ := risk.NewCaptchaEvidenceCustody(a)
	next, _ := risk.NewCaptchaEvidenceCustody(b)
	rotation, err := NewCaptchaSiteSecretRotation(CaptchaSiteSecretRotationConfig{Authority: site, Current: current, Next: next, EvidenceKeys: []risk.EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []migrations.Source{CaptchaSiteSecretMigrationSource{Schema: site.config.Schema, Version: 70}, CaptchaSiteSecretProvisioningSource{Rotation: rotation, Version: 71}} {
		ms, err := source.Load(context.Background())
		if err != nil || len(ms) != 1 || ms[0].DownSQL() != "" {
			t.Fatal("selected forward source", err)
		}
	}
}

func TestCaptchaSecretRotationRepositoryRequiresReviewedReplayCustody(t *testing.T) {
	site, key, _, currentConfig, nextConfig := secretNativeConfiguration(t)
	current, err := risk.NewCaptchaEvidenceCustody(currentConfig)
	if err != nil {
		t.Fatal(err)
	}
	next, err := risk.NewCaptchaEvidenceCustody(nextConfig)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := NewCaptchaSiteSecretRotation(CaptchaSiteSecretRotationConfig{Authority: site, Current: current, Next: next, EvidenceKeys: []risk.EvidenceKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	for name, selected := range map[string]risk.CaptchaEvidenceIssuerConfig{"current": currentConfig, "next": nextConfig} {
		t.Run(name, func(t *testing.T) {
			replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x71}, 32))
			if err != nil {
				t.Fatal(err)
			}
			selected.Replay, err = risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: secretNativePolicy(t), Provider: site.config.Provider, Site: site.config.Site, APIProfile: site.config.APIProfile, ConfigurationVersion: site.config.ConfigurationVersion, MaxTokenBytes: 2048, Keys: []risk.CaptchaReplayKey{replayKey}})
			if err != nil {
				t.Fatal(err)
			}
			foreign, err := risk.NewCaptchaEvidenceCustody(selected)
			if err != nil {
				t.Fatal(err)
			}
			cfg := Config{Schema: site.config.Schema, PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{foreign}, CaptchaSiteSecretRotation: rotation}
			if _, err := NewRepository(cfg); err == nil {
				t.Fatal("foreign replay key accepted as reviewed provider-secret custody")
			}
			cfg.CaptchaCustody = []risk.CaptchaEvidenceCustody{current}
			if name == "next" {
				cfg.CaptchaCustody[0] = next
			}
			if _, err := NewRepository(cfg); err != nil {
				t.Fatal("reviewed custody rejected", err)
			}
		})
	}
}
