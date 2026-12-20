package captcha_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/captcha"
)

// This coordinator-port double proves public composition, not PostgreSQL commit.
type observedIssuerExecutor struct {
	record risk.CaptchaEvidenceRecord
	writes int
}

func (e *observedIssuerExecutor) Resolve(_ context.Context, i risk.CaptchaEvidenceIntent) (risk.CaptchaEvidenceExecution, error) {
	if e.writes != 0 {
		return risk.NewCaptchaEvidenceExecution(i, risk.EvidenceCommitted, e.record)
	}
	return risk.NewCaptchaEvidenceExecution(i, risk.EvidenceMissing, risk.CaptchaEvidenceRecord{})
}
func (e *observedIssuerExecutor) Execute(_ context.Context, i risk.CaptchaEvidenceIssue) (risk.CaptchaEvidenceExecution, error) {
	var err error
	e.record, err = i.Materialize(i.Prepared().PreparedAt)
	if err != nil {
		return risk.CaptchaEvidenceExecution{}, err
	}
	e.writes++
	return risk.NewCaptchaEvidenceExecution(i.Intent(), risk.EvidenceCommitted, e.record)
}

type observedIssuerAudit struct{ records []audit.Record }

func (s *observedIssuerAudit) Append(_ context.Context, r audit.Record) (audit.AppendResult, error) {
	s.records = append(s.records, r)
	return audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted}, nil
}
func (s *observedIssuerAudit) AppendBatch(ctx context.Context, rs []audit.Record) (audit.BatchResult, error) {
	b := audit.BatchResult{}
	for _, r := range rs {
		a, err := s.Append(ctx, r)
		if err != nil {
			return b, err
		}
		b.Results = append(b.Results, a)
	}
	return b, nil
}

func observedIssuerPolicy(t *testing.T) risk.Policy {
	t.Helper()
	profiles := []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "captcha"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "captcha"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "captcha"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status", "captcha"}},
	}
	p, err := risk.NewPolicy(risk.PolicyConfig{Version: 1, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: profiles})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNeutralObservedIssuerConsumerKeepsSuccessAndBindingDenialSeparate(t *testing.T) {
	for _, scenario := range []string{"solved", "foreign-action", "rejected"} {
		t.Run(scenario, func(t *testing.T) {
			config := profile()
			calls := 0
			client, err := captcha.New(config, providerFunc(func(_ context.Context, r captcha.VerifyRequest) (captcha.ProviderResult, error) {
				calls++
				result := solved(config, r)
				if scenario == "foreign-action" {
					result.Evidence.Action.Value = "reset"
				}
				if scenario == "rejected" {
					result.Outcome, result.Evidence.Success = captcha.OutcomeRejected, false
				}
				return result, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{1}, 32))
			if err != nil {
				t.Fatal(err)
			}
			replay, err := risk.NewCaptchaReplayPolicy(risk.CaptchaReplayPolicyConfig{Policy: observedIssuerPolicy(t), Provider: config.Provider, Site: config.SiteKey, APIProfile: config.APIProfile, ConfigurationVersion: config.ConfigurationVersion, MaxTokenBytes: config.MaxTokenBytes, Keys: []risk.CaptchaReplayKey{replayKey}})
			if err != nil {
				t.Fatal(err)
			}
			key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32))
			if err != nil {
				t.Fatal(err)
			}
			executor, sink := &observedIssuerExecutor{}, &observedIssuerAudit{}
			issuer, err := risk.NewCaptchaEvidenceIssuer(risk.CaptchaEvidenceIssuerConfig{Replay: replay, API: config.API, Version: config.Version, Tier: config.Tier, Capabilities: risk.CaptchaCapabilities{Hostname: true, Action: true, ChallengeTime: true}, Hostnames: config.Hostnames, ExpectedAction: config.ExpectedAction, Lifetime: config.Lifetime, ChallengeMaxAge: config.ChallengeMaxAge, Timeout: config.Timeout, Clock: config.Clock.Now, Verify: client.Observe, Keys: []risk.EvidenceKey{key}, Executor: executor})
			if err != nil {
				t.Fatal(err)
			}
			observed, err := risk.NewObservedCaptchaEvidenceIssuer(issuer, risk.CaptchaObservationConfig{Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second, OnLoss: func(context.Context, *risk.CaptchaAuditError) error { t.Fatal("unexpected audit loss"); return nil }})
			if err != nil {
				t.Fatal(err)
			}
			command := identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")
			flow, err := risk.NewFlowContext(risk.FlowContextInput{Kind: risk.FlowPreAuth, Tenant: string(command), Operation: "identity.password.signup", AnonymousFlow: string(command), PreAuthTransaction: string(command), ChallengeID: string(command), RequestFingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
			if err != nil {
				t.Fatal(err)
			}
			token := []byte("synthetic-secret-provider-token")
			intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(command), Flow: flow}, token)
			if err != nil {
				t.Fatal(err)
			}
			a := risk.CaptchaAuditAttribution{Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, CorrelationID: command, PolicyID: string(command), PolicyVersion: 1}
			result, err := observed.Issue(context.Background(), intent, token, a)
			if err != nil {
				t.Fatal(err)
			}
			if scenario != "solved" {
				if result.Outcome != risk.EvidenceDenied || result.Evidence.Reference.Reveal() != "" || executor.writes != 0 || len(sink.records) != 1 {
					t.Fatal("neutral action mismatch produced proof or lost rejection audit")
				}
				r := sink.records[0]
				wantAction, wantResult := "identity.captcha.detect_binding_mismatch", "binding_mismatch"
				if scenario == "rejected" {
					wantAction, wantResult = "identity.captcha.reject", "denied"
				}
				encoded, encodeErr := audit.CanonicalJSON(r)
				if encodeErr != nil || r.Action() != wantAction || r.Attributes()["provider.result"] != wantResult || r.Attributes()["command.id"] != string(command) || strings.Contains(string(encoded), "synthetic-secret") || strings.Contains(string(encoded), config.SiteKey) || strings.Contains(string(encoded), "example.com") {
					t.Fatal("neutral callback rejection lost safe canonical attribution", encodeErr)
				}
				return
			}
			if result.Outcome != risk.EvidenceCommitted || result.Evidence.Reference.Reveal() == "" || executor.writes != 1 || len(sink.records) != 0 {
				t.Fatal("neutral solved facts failed or duplicated native success audit")
			}
			replayed, err := observed.Issue(context.Background(), intent, token, a)
			if err != nil || replayed != result || calls != 1 || executor.writes != 1 || len(sink.records) != 0 {
				t.Fatal("committed consumer replay changed original custody or emitted rejection", err)
			}
		})
	}
}
