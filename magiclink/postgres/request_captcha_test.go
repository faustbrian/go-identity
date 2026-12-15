package magiclinkpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
)

func requestCaptchaPolicy(t *testing.T) risk.Policy {
	t.Helper()
	profiles := []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2},
	}
	for i := range profiles {
		profiles[i].RequiredSignals = []string{"status", "velocity", "captcha"}
	}
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Profiles: profiles, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := policy.WithMagicLinkRequestCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	return selected
}

func requestCaptchaConfig(t *testing.T, callback func()) RequestCaptchaConfig {
	t.Helper()
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{111}, 32))
	if err != nil {
		t.Fatal(err)
	}
	replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: requestCaptchaPolicy(t), Provider: "turnstile", Site: "magic-site", APIProfile: "siteverify/v0", ConfigurationVersion: "magic-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{112}, 32), bytes.Repeat([]byte{113}, 32))
	if err != nil {
		t.Fatal(err)
	}
	threshold := 0.5
	issuer := risk.CaptchaEvidenceIssuerConfig{Replay: replay, API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true, Origin: true, Action: true, Score: true}, Hostnames: []string{"app.test"}, Origins: []string{"https://app.test"}, ExpectedAction: "magic-link-request", ScoreThreshold: &threshold, Lifetime: time.Minute, Timeout: time.Second, Keys: []risk.EvidenceKey{key}, Clock: func() time.Time { callback(); return time.Now() }, Verify: func(context.Context, risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		callback()
		return risk.CaptchaObservation{}, nil
	}}
	custody, err := risk.NewCaptchaEvidenceCustody(issuer)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := riskpostgres.NewRepository(riskpostgres.Config{Schema: "magic_captcha_risk", PolicyVersion: 3, EvidenceKeys: issuer.Keys, EnvelopeKeys: map[string][]byte{"current": bytes.Repeat([]byte{114}, 32)}, CurrentEnvelopeKey: "current", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	return RequestCaptchaConfig{ConfigurationID: "magic-request-captcha-v1", Repository: repository, Issuer: issuer}
}

func TestRequestCaptchaFreezesBorrowedProfileWithoutProviderWork(t *testing.T) {
	calls := 0
	c := requestCaptchaConfig(t, func() { calls++ })
	frozen, err := freezeRequestCaptcha(c)
	if err != nil || frozen == nil || calls != 0 {
		t.Fatal("native request profile invoked a provider or failed at startup", err)
	}
	c.Issuer.Hostnames[0], c.Issuer.Origins[0], *c.Issuer.ScoreThreshold = "changed.test", "https://changed.test", 0.9
	if frozen.Issuer.Hostnames[0] != "app.test" || frozen.Issuer.Origins[0] != "https://app.test" || *frozen.Issuer.ScoreThreshold != 0.5 {
		t.Fatal("caller mutation changed selected verifier profile")
	}
	if _, err := json.Marshal(frozen); err == nil {
		t.Fatal("native verifier profile serialized")
	}
	if strings.Contains(fmt.Sprintf("%+v", frozen), "magic-site") {
		t.Fatal("native verifier diagnostics disclosed profile")
	}
	for _, change := range []func(*RequestCaptchaConfig){
		func(c *RequestCaptchaConfig) { c.ConfigurationID = "" },
		func(c *RequestCaptchaConfig) { c.Repository = nil },
		func(c *RequestCaptchaConfig) { c.Issuer.Clock = nil },
		func(c *RequestCaptchaConfig) { c.Issuer.Verify = nil },
	} {
		wrong := requestCaptchaConfig(t, func() { calls++ })
		change(&wrong)
		if _, err := freezeRequestCaptcha(wrong); err == nil {
			t.Fatal("incomplete selected verifier profile accepted")
		}
	}
	if calls != 0 {
		t.Fatal("startup validation consulted verifier or clock")
	}
}

func TestRequestCaptchaIntentCorrelatesOriginalOpaqueInput(t *testing.T) {
	profile, key := [32]byte{1}, [32]byte{2}
	token := []byte("synthetic-opaque-challenge")
	first := requestCaptchaTokenField(profile, key, token)
	again := requestCaptchaTokenField(profile, key, bytes.Clone(token))
	stableDigest := first.Name == again.Name && first.Value.Kind == identity.FeatureText && again.Value.Kind == identity.FeatureText && first.Value.Text == again.Value.Text
	if first.Value.Text == string(token) || !stableDigest {
		t.Fatal("original opaque input is exposed or unstable")
	}
	scope := kernel.RequestKeyScope{TenantID: "tenant", ActorID: "ingress", Method: "POST", RouteID: "identity.magic-link.request"}
	intent, err := requestCaptchaIntent(scope, []identity.FeatureField{first}, key)
	if err != nil || intent == ([32]byte{}) {
		t.Fatal(err)
	}
	changed, err := requestCaptchaIntent(scope, []identity.FeatureField{requestCaptchaTokenField(profile, key, []byte("other response"))}, key)
	if err != nil || intent == changed {
		t.Fatal("different provider input reused original keyed intent", err)
	}
}

func TestRequestCaptchaSelectionNeverFallsBackToOrdinaryRequest(t *testing.T) {
	selected := &RequestService{captcha: &RequestCaptchaConfig{}}
	if out, err := selected.Request(context.Background(), magiclink.RequestRequest{}); err == nil || out != (magiclink.RequestResult{}) {
		t.Fatal("selected service admitted the proof-free entry point")
	}
	ordinary := &RequestService{}
	if out, err := ordinary.RequestWithCaptcha(context.Background(), magiclink.CaptchaRequest{}); err == nil || out != (magiclink.RequestResult{}) {
		t.Fatal("ordinary service silently selected a CAPTCHA profile")
	}
}
