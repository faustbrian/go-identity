package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
)

func signupCaptchaBindingFixture() identity.CommandBinding {
	return identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", AnonymousFlowID: "AgICAgICAgICAgICAgICAg", ActorID: "ingress", ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.password.signup", PolicyID: "signup", PolicyVersion: 3, SchemaID: "password-signup", SchemaVersion: 1, CorrelationID: "signup-correlation"}
}

func signupCaptchaExecutorFixture(b identity.CommandBinding) riskpostgres.ExecutorConfig {
	return riskpostgres.ExecutorConfig{PolicyID: b.PolicyID, Caller: authorization.DecisionContext{PolicyRevision: authorization.Revision(b.PolicyVersion), Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: b.ActorKind, ID: authorization.SubjectID(b.ActorID)}, Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(b.OperationID)}, Attributes: authorization.Attributes{"original": authorization.StringValue("preserved")}}}}
}

func signupCaptchaConfigFixture(t *testing.T, callback func()) *SignupCaptchaConfig {
	t.Helper()
	profiles := []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2},
	}
	for i := range profiles {
		profiles[i].RequiredSignals = []string{"status", "captcha"}
	}
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Profiles: profiles, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{21}, 32))
	if err != nil {
		t.Fatal(err)
	}
	replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: "turnstile", Site: "signup-site", APIProfile: "siteverify/v0", ConfigurationVersion: "signup-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{22}, 32), bytes.Repeat([]byte{23}, 32))
	if err != nil {
		t.Fatal(err)
	}
	threshold := 0.5
	issuer := risk.CaptchaEvidenceIssuerConfig{Replay: replay, API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true, Origin: true, Score: true}, Hostnames: []string{"identity.test"}, Origins: []string{"https://identity.test"}, ScoreThreshold: &threshold, Lifetime: time.Minute, Timeout: time.Second, Keys: []risk.EvidenceKey{key}, Clock: func() time.Time { callback(); return time.Now() }, Verify: func(context.Context, risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		callback()
		return risk.CaptchaObservation{}, nil
	}}
	custody, err := risk.NewCaptchaEvidenceCustody(issuer)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := riskpostgres.NewRepository(riskpostgres.Config{Schema: "signup_risk", PolicyVersion: 3, EvidenceKeys: issuer.Keys, EnvelopeKeys: map[string][]byte{"current": bytes.Repeat([]byte{24}, 32)}, CurrentEnvelopeKey: "current", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	return &SignupCaptchaConfig{ConfigurationID: "signup-captcha-v1", Repository: repository, Issuer: issuer}
}

func TestSignupCaptchaIssuanceKeepsStableDistinctOriginalBinding(t *testing.T) {
	b := signupCaptchaBindingFixture()
	first, err := signupCaptchaIssuanceID(b)
	if err != nil || first == b.CommandID || first == "" {
		t.Fatal("issuance did not select a distinct command", err)
	}
	if _, err := identity.ParseCommandID(string(first)); err != nil {
		t.Fatal("issuance identity is not canonical", err)
	}
	again, err := signupCaptchaIssuanceID(b)
	if err != nil || first != again {
		t.Fatal("retry changed original issuance identity", err)
	}
	for _, change := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		func(b *identity.CommandBinding) { b.TenantID = "another-tenant" },
	} {
		next := b
		change(&next)
		id, err := signupCaptchaIssuanceID(next)
		if err != nil || id == first {
			t.Fatal("foreign original command shared issuance identity", err)
		}
	}
	username := b
	username.OperationID, username.SchemaID = "identity.username.signup", "username-signup"
	id, err := signupCaptchaIssuanceID(username)
	again, againErr := signupCaptchaIssuanceID(username)
	if err != nil || againErr != nil || id == first || id == username.CommandID || id != again {
		t.Fatal("username signup issuance was not stable and distinct", err, againErr)
	}
	for _, change := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.CommandID = "not-canonical" },
		func(b *identity.CommandBinding) { b.AnonymousFlowID = "" },
		func(b *identity.CommandBinding) { b.UserID = "invented-user" },
		func(b *identity.CommandBinding) {
			b.OperationID = "identity.username.signup"
		},
		func(b *identity.CommandBinding) { b.RecordID = "invented-record" },
		func(b *identity.CommandBinding) { b.PolicyVersion = 0 },
	} {
		wrong := b
		change(&wrong)
		if _, err := signupCaptchaIssuanceID(wrong); err == nil {
			t.Fatal("malformed or unsupported original command admitted")
		}
	}
}

func TestSignupCaptchaFreezesConfigurationWithoutCallbacks(t *testing.T) {
	calls := 0
	c := signupCaptchaConfigFixture(t, func() { calls++ })
	frozen, err := freezeSignupCaptcha(c)
	if err != nil || frozen == nil || frozen == c || calls != 0 || frozen.Repository != c.Repository {
		t.Fatal("startup did not freeze native composition without IO", err)
	}
	c.Issuer.Hostnames[0], c.Issuer.Origins[0], c.Issuer.Keys[0], *c.Issuer.ScoreThreshold = "foreign.test", "https://foreign.test", risk.EvidenceKey{}, 0.9
	if frozen.Issuer.Hostnames[0] != "identity.test" || frozen.Issuer.Origins[0] != "https://identity.test" || frozen.Issuer.Keys[0] == (risk.EvidenceKey{}) || *frozen.Issuer.ScoreThreshold != 0.5 {
		t.Fatal("caller mutation changed selected immutable verifier policy")
	}
	if disabled, err := freezeSignupCaptcha(nil); err != nil || disabled != nil {
		t.Fatal("unselected optional composition no longer stays disabled", err)
	}
	for _, change := range []func(*SignupCaptchaConfig){
		func(c *SignupCaptchaConfig) { c.ConfigurationID = "" },
		func(c *SignupCaptchaConfig) { c.Repository = nil },
		func(c *SignupCaptchaConfig) { c.Repository = &riskpostgres.Repository{} },
		func(c *SignupCaptchaConfig) { c.Issuer.Clock = nil },
		func(c *SignupCaptchaConfig) { c.Issuer.Verify = nil },
		func(c *SignupCaptchaConfig) { c.Issuer.Executor = &riskpostgres.CaptchaExecutor{} },
		func(c *SignupCaptchaConfig) { c.Issuer.Hostnames = []string{"invalid host"} },
	} {
		wrong := *frozen
		change(&wrong)
		if _, err := freezeSignupCaptcha(&wrong); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("malformed native composition admitted", err)
		}
	}
	if calls != 0 {
		t.Fatal("configuration validation invoked runtime callbacks")
	}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if text := fmt.Sprintf(verb, frozen); text != "passwordpostgres.SignupCaptchaConfig(redacted)" {
			t.Fatal("startup composition diagnostic disclosed custody")
		}
	}
	if _, err := json.Marshal(frozen); !errors.Is(err, risk.ErrSensitiveSerialization) {
		t.Fatal("startup composition allowed implicit export", err)
	}
}

func TestSignupCaptchaProjectsOriginalVerifiedCallerAndIntentOnly(t *testing.T) {
	b := signupCaptchaBindingFixture()
	executor := signupCaptchaExecutorFixture(b)
	original := executor.Caller.Clone()
	digest := [32]byte{31}
	projection, err := signupCaptchaExecutor(executor, b, digest)
	if err != nil {
		t.Fatal(err)
	}
	wantFlow := risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), AnonymousFlow: b.AnonymousFlowID, PreAuthTransaction: b.AnonymousFlowID, ChallengeID: b.AnonymousFlowID, RequestFingerprint: base64.RawURLEncoding.EncodeToString(digest[:])}
	wantCaller := original.Clone()
	wantCaller.Request.Action = authorization.Action(riskpostgres.CaptchaIssueOperation(identity.FeatureSubjectAnonymousFlow).OperationID)
	wantCaller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(b.AnonymousFlowID)}
	if projection.Flow != wantFlow || !reflect.DeepEqual(projection.Executor.Caller, wantCaller) || projection.Executor.PolicyID != executor.PolicyID {
		t.Fatal("native projection replaced original actor, policy, protected flow or keyed intent")
	}
	projection.Executor.Caller.Request.Attributes["original"] = authorization.StringValue("changed")
	if !reflect.DeepEqual(executor.Caller, original) {
		t.Fatal("native projection mutated caller-owned provenance")
	}
	for _, change := range []func(*riskpostgres.ExecutorConfig){
		func(c *riskpostgres.ExecutorConfig) { c.Caller.Request.Tenant = "foreign" },
		func(c *riskpostgres.ExecutorConfig) { c.Caller.Request.Subject.ID = "foreign" },
		func(c *riskpostgres.ExecutorConfig) { c.Caller.Request.Subject.Kind = authorization.SubjectUser },
		func(c *riskpostgres.ExecutorConfig) { c.Caller.Request.Action = "identity.password.signin" },
		func(c *riskpostgres.ExecutorConfig) { c.Caller.Request.Resource.Type = "identity.user" },
		func(c *riskpostgres.ExecutorConfig) { c.Caller.Request.Resource.ID = "foreign" },
		func(c *riskpostgres.ExecutorConfig) { c.Caller.PolicyRevision++ },
		func(c *riskpostgres.ExecutorConfig) { c.PolicyID = "foreign" },
	} {
		wrong := executor
		wrong.Caller = executor.Caller.Clone()
		change(&wrong)
		if _, err := signupCaptchaExecutor(wrong, b, digest); err == nil {
			t.Fatal("foreign verified caller was relabeled as original signup scope")
		}
	}
	if _, err := signupCaptchaExecutor(executor, b, [32]byte{}); err == nil {
		t.Fatal("missing keyed original intent admitted")
	}
}

func TestSignupCaptchaRejectsInvalidRuntimeBeforeProviderOrClock(t *testing.T) {
	calls := 0
	c := signupCaptchaConfigFixture(t, func() { calls++ })
	b := signupCaptchaBindingFixture()
	for _, selected := range []*SignupCaptchaConfig{nil, {}, c} {
		use, err := issueSignupCaptcha(context.Background(), selected, signupCaptchaExecutorFixture(b), b, [32]byte{31}, []byte("synthetic-private-token"))
		if err == nil || use.Prepared().Signature != ([32]byte{}) || strings.Contains(err.Error(), "synthetic-private-token") {
			t.Fatal("unowned runtime admitted or exposed token")
		}
	}
	if calls != 0 {
		t.Fatal("invalid native runtime invoked provider or clock")
	}
}
