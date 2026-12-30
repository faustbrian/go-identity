package postgres

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// replayVariant rebuilds the fixture's captcha replay policy with one
// field changed, so a configuration differs only in that scope field.
func replayVariant(t *testing.T, change func(*risk.CaptchaReplayPolicyConfig)) *risk.CaptchaReplayPolicy {
	t.Helper()
	pc := risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2},
	}}
	for i := range pc.Profiles {
		pc.Profiles[i].RequiredSignals = []string{"captcha", "status", "velocity"}
	}
	policy, err := risk.NewPolicy(pc)
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x21}, 32))
	if err != nil {
		t.Fatal(err)
	}
	config := risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: "turnstile", Site: "fixture-site", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{key}}
	change(&config)
	replay, err := risk.NewCaptchaReplayPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	return &replay
}

// The verifier pair needs an authority, valid current and next custody,
// an authority scope equal to the current replay scope and a next replay
// scope equal to the current one; each difference is refused alone.
func TestCaptchaSiteVerifierPairRefusesEachMismatch(t *testing.T) {
	change, key, old, next := configurationFixture(t)
	custody := func(c risk.CaptchaEvidenceIssuerConfig) risk.CaptchaEvidenceCustody {
		t.Helper()
		out, err := risk.NewCaptchaEvidenceCustody(c)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := func() CaptchaSiteConfigurationChangeConfig {
		return CaptchaSiteConfigurationChangeConfig{Authority: change.site, Current: custody(old), Next: custody(next), EvidenceKeys: []risk.EvidenceKey{key}}
	}
	if _, err := newCaptchaSiteVerifierPair(base()); err != nil {
		t.Fatal("the fixture pair was refused", err)
	}
	other, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x32}, 32), bytes.Repeat([]byte{0x33}, 32))
	if err != nil {
		t.Fatal(err)
	}
	foreign := old
	foreign.Keys = []risk.EvidenceKey{other}
	rows := map[string]func(*CaptchaSiteConfigurationChangeConfig){
		"a missing authority":       func(c *CaptchaSiteConfigurationChangeConfig) { c.Authority = nil },
		"current under another key": func(c *CaptchaSiteConfigurationChangeConfig) { c.Current = custody(foreign) },
		"next under another key":    func(c *CaptchaSiteConfigurationChangeConfig) { c.Next = custody(foreign) },
	}
	for name, field := range map[string]func(*CaptchaSiteAuthorityConfig){
		"another authority provider":      func(a *CaptchaSiteAuthorityConfig) { a.Provider = "hcaptcha" },
		"another authority site":          func(a *CaptchaSiteAuthorityConfig) { a.Site = "other-site" },
		"another authority API profile":   func(a *CaptchaSiteAuthorityConfig) { a.APIProfile = "siteverify/v1" },
		"another authority configuration": func(a *CaptchaSiteAuthorityConfig) { a.ConfigurationVersion = "fixture-v2" },
	} {
		cfg := change.site.config
		field(&cfg)
		authority, err := NewCaptchaSiteAuthority(cfg)
		if err != nil {
			t.Fatal(name, err)
		}
		rows[name] = func(c *CaptchaSiteConfigurationChangeConfig) { c.Authority = authority }
	}
	for name, field := range map[string]func(*risk.CaptchaReplayPolicyConfig){
		"another next provider":      func(r *risk.CaptchaReplayPolicyConfig) { r.Provider = "hcaptcha" },
		"another next site":          func(r *risk.CaptchaReplayPolicyConfig) { r.Site = "other-site" },
		"another next API profile":   func(r *risk.CaptchaReplayPolicyConfig) { r.APIProfile = "siteverify/v1" },
		"another next configuration": func(r *risk.CaptchaReplayPolicyConfig) { r.ConfigurationVersion = "fixture-v2" },
		"another next replay key": func(r *risk.CaptchaReplayPolicyConfig) {
			k, err := risk.NewCaptchaReplayKey(2, bytes.Repeat([]byte{0x22}, 32))
			if err != nil {
				t.Fatal(err)
			}
			r.Keys = []risk.CaptchaReplayKey{k}
		},
	} {
		variant := next
		variant.Replay = *replayVariant(t, field)
		rows[name] = func(c *CaptchaSiteConfigurationChangeConfig) { c.Next = custody(variant) }
	}
	unchanged := next
	unchanged.Replay = *replayVariant(t, func(*risk.CaptchaReplayPolicyConfig) {})
	if _, err := newCaptchaSiteVerifierPair(CaptchaSiteConfigurationChangeConfig{Authority: change.site, Current: custody(old), Next: custody(unchanged), EvidenceKeys: []risk.EvidenceKey{key}}); err != nil {
		t.Fatal("a rebuilt but equal next replay scope was refused", err)
	}
	for name, mutate := range rows {
		c := base()
		mutate(&c)
		if _, err := newCaptchaSiteVerifierPair(c); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("the verifier pair accepted", name, err)
		}
	}
}
