package postgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// Captures the native issuance so a test can precheck a genuine signed use.
type captchaIssueCapture struct{ issue risk.CaptchaEvidenceIssue }

func (c *captchaIssueCapture) Resolve(_ context.Context, i risk.CaptchaEvidenceIntent) (risk.CaptchaEvidenceExecution, error) {
	return risk.NewCaptchaEvidenceExecution(i, risk.EvidenceMissing, risk.CaptchaEvidenceRecord{})
}

func (c *captchaIssueCapture) Execute(_ context.Context, issue risk.CaptchaEvidenceIssue) (risk.CaptchaEvidenceExecution, error) {
	c.issue = issue
	return risk.CaptchaEvidenceExecution{}, errors.New("captured")
}

func sendCaptchaRoundTripFixture(t *testing.T, consumer identity.CommandID) (*authenticationSendContributor, identity.Command, risk.CaptchaEvidenceUse) {
	t.Helper()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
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
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{0x21}, 32))
	if err != nil {
		t.Fatal(err)
	}
	replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: policy, Provider: "turnstile", Site: "fixture-site", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", MaxTokenBytes: 8192, Keys: []risk.CaptchaReplayKey{replayKey}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x23}, 32))
	if err != nil {
		t.Fatal(err)
	}
	capture := &captchaIssueCapture{}
	cfg := risk.CaptchaEvidenceIssuerConfig{Replay: replay, API: "siteverify", Version: "v0", Tier: "free", Capabilities: risk.CaptchaCapabilities{Hostname: true}, Hostnames: []string{"example.com"}, Lifetime: time.Minute, Timeout: 5 * time.Second, Clock: func() time.Time { return now }, Keys: []risk.EvidenceKey{key}, Executor: capture, Verify: func(_ context.Context, r risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
		return risk.CaptchaObservation{Flow: r.Flow, CommandID: r.CommandID, Provider: "turnstile", Site: "fixture-site", APIProfile: "siteverify/v0", ConfigurationVersion: "fixture-v1", API: "siteverify", Version: "v0", Tier: "free", Outcome: risk.CaptchaSolved, Hostname: risk.CaptchaString{Available: true, Value: "example.com"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)}, nil
	}}
	issuer, err := risk.NewCaptchaEvidenceIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	flowID := "AQEBAQEBAQEBAQEBAQEBAQ"
	flow, err := risk.NewFlowContext(risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: "tenant", Operation: "identity.otp.send", AnonymousFlow: flowID, PreAuthTransaction: flowID, ChallengeID: flowID, RequestFingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
	if err != nil {
		t.Fatal(err)
	}
	token := []byte("synthetic-provider-token")
	intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: "BQUFBQUFBQUFBQUFBQUFBQ", Flow: flow}, token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Issue(context.Background(), intent, token); err == nil || capture.issue.Prepared().Binding.KeyVersion == 0 {
		t.Fatal("fixture did not capture native issuance")
	}
	record, err := capture.issue.Materialize(now.Add(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Clock = func() time.Time { return now.Add(2 * time.Microsecond) }
	issuer, err = risk.NewCaptchaEvidenceIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	use, err := issuer.PrecheckUse(context.Background(), capture.issue, risk.CaptchaEvidenceUseRequest{CommandID: string(consumer), Actor: "verified-service", Flow: flow, Reference: record.Reference}, record)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := risk.NewCaptchaEvidenceCustody(cfg)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := riskpg.NewRepository(riskpg.Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrap": bytes.Repeat([]byte{0x24}, 32)}, CurrentEnvelopeKey: "wrap", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		t.Fatal(err)
	}
	op := issuanceOperation(identity.FeatureSubjectAnonymousFlow)
	b := identity.CommandBinding{CommandID: consumer, TenantID: "tenant", AnonymousFlowID: flowID, ActorID: "verified-service", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, PolicyID: "policy", PolicyVersion: 3, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: "AwMDAwMDAwMDAwMDAwMDAw", CorrelationID: string(consumer)}
	cookie := bearer.NewBearerCredential("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	command, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{
		{Name: "otp.send-configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Repeat([]byte{1}, 32)}},
		{Name: "otp.send-request", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{2}}},
	}}, cookie)
	if err != nil {
		t.Fatal(err)
	}
	owner := &authenticationSendContributor{store: &Contributor{sendCaptcha: &SendCaptchaConfig{ConfigurationID: "fixture", Repository: repository}}}
	return owner, command, use
}

func TestSendCaptchaAttachAndStripRoundTrip(t *testing.T) {
	consumer := identity.CommandID("AgICAgICAgICAgICAgICAg")
	owner, command, use := sendCaptchaRoundTripFixture(t, consumer)
	checkpoint, err := owner.sendCaptchaCheckpoint(command, use)
	if err != nil {
		t.Fatal("genuine use did not checkpoint", err)
	}
	delivery := kernel.ContributorDescriptor{Owner: "identity/delivery/postgres", ContractID: "identity.delivery", Version: 1}
	base := kernel.ContributorDescriptor{Owner: "identity/otp/postgres", ContractID: "identity.otp.store", Version: 1}
	for _, plan := range []kernel.CommandPlan{
		{Contributors: []kernel.ContributorDescriptor{base}},
		{Contributors: []kernel.ContributorDescriptor{base, delivery}, Delivery: &kernel.DeliveryPlan{Contributor: delivery}},
	} {
		attached, final, err := owner.withSendCaptcha(command, plan, checkpoint)
		if err != nil || final.CaptchaEvidence == nil || len(final.Contributors) != len(plan.Contributors)+1 {
			t.Fatal("checkpoint did not attach", err)
		}
		if plan.Delivery != nil && final.Contributors[len(final.Contributors)-1] != delivery {
			t.Fatal("risk owner not placed before delivery")
		}
		if cookie, ok := attached.PreAuthCookie(); !ok || cookie.Token() == "" {
			t.Fatal("attached command lost its original cookie")
		}
		bare, restored, fields, err := owner.withoutSendCaptcha(attached, final)
		if err != nil || !reflect.DeepEqual(restored, plan) || !reflect.DeepEqual(fields, checkpoint.Fields) {
			t.Fatal("strip did not restore the exact projection", err)
		}
		x, _ := bare.Feature()
		y, _ := command.Feature()
		if !reflect.DeepEqual(x, y) {
			t.Fatal("strip changed the original fields")
		}
		// A plan whose signed evidence does not match the command is refused.
		swapped := final
		evidence := *final.CaptchaEvidence
		evidence.Signature[0]++
		swapped.CaptchaEvidence = &evidence
		if _, _, _, err := owner.withoutSendCaptcha(attached, swapped); err == nil {
			t.Fatal("swapped plan evidence accepted")
		}
	}
	// A checkpoint from another consuming command cannot attach.
	otherOwner, otherCommand, otherUse := sendCaptchaRoundTripFixture(t, "BAQEBAQEBAQEBAQEBAQEBA")
	foreign, err := otherOwner.sendCaptchaCheckpoint(otherCommand, otherUse)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := owner.withSendCaptcha(command, kernel.CommandPlan{Contributors: []kernel.ContributorDescriptor{base}}, foreign); err == nil {
		t.Fatal("swapped checkpoint attached to another command")
	}
	tampered := *checkpoint
	tampered.Fields = append([]identity.FeatureField(nil), checkpoint.Fields...)
	tampered.Fields[len(tampered.Fields)-1].Value.Text += "0"
	if _, _, err := owner.withSendCaptcha(command, kernel.CommandPlan{Contributors: []kernel.ContributorDescriptor{base}}, &tampered); err == nil {
		t.Fatal("tampered checkpoint attached")
	}
}

func TestSendCaptchaRetainedScopeIsItsOwnAttempt(t *testing.T) {
	consumer := identity.CommandID("AgICAgICAgICAgICAgICAg")
	owner, command, use := sendCaptchaRoundTripFixture(t, consumer)
	checkpoint, err := owner.sendCaptchaCheckpoint(command, use)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := owner.retainedRiskScope(command, checkpoint)
	if err != nil || scope.Attempt != checkpoint.Plan.IssuanceCommandID || scope.Attempt == string(consumer) {
		t.Fatal("retained admission not scoped to its own attempt", err)
	}
	self := *checkpoint
	self.Plan.IssuanceCommandID = string(consumer)
	if _, err := owner.retainedRiskScope(command, &self); err == nil {
		t.Fatal("consumer scope accepted as an attempt")
	}
	if _, err := owner.retainedRiskScope(command, nil); err == nil {
		t.Fatal("selected owner restored without its attempt")
	}
	ordinary := &authenticationSendContributor{store: &Contributor{}}
	if s, err := ordinary.retainedRiskScope(command, nil); err != nil || s.Attempt != string(consumer) {
		t.Fatal("ordinary owner changed its scope", err)
	}
	if _, err := ordinary.retainedRiskScope(command, checkpoint); err == nil {
		t.Fatal("ordinary owner accepted a CAPTCHA attempt scope")
	}
}
