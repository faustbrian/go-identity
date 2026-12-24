package risk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

type captchaAuditSink struct {
	records []audit.Record
	fail    bool
	wait    bool
}

func TestObservedCaptchaDiagnosticsDoNotTraverseAttributionOrSink(t *testing.T) {
	private := "synthetic-private-attribution"
	for _, value := range []any{
		CaptchaAuditAttribution{PolicyID: private, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: private}},
		CaptchaObservationConfig{Delivery: audit.RecorderConfig{Sink: struct {
			*captchaAuditSink
			Private string
		}{&captchaAuditSink{}, private}}},
		ObservedCaptchaEvidenceIssuer{},
		CaptchaAuditError{command: identity.CommandID(private)},
	} {
		if strings.Contains(fmt.Sprintf("%#v %+v", value, value), private) {
			t.Fatal("observed diagnostics disclosed correlated attribution")
		}
		if _, err := json.Marshal(value); !errors.Is(err, ErrSensitiveSerialization) {
			t.Fatal("observed state serialized", err)
		}
	}
}

func (s *captchaAuditSink) Append(ctx context.Context, r audit.Record) (audit.AppendResult, error) {
	if s.wait {
		<-ctx.Done()
		return audit.AppendResult{}, audit.NewAppendError(audit.AppendUnknown, ctx.Err())
	}
	if s.fail {
		return audit.AppendResult{}, audit.NewAppendError(audit.AppendUnknown, errors.New("synthetic-secret-provider-error"))
	}
	if err := ctx.Err(); err != nil {
		return audit.AppendResult{}, err
	}
	s.records = append(s.records, r)
	return audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted}, nil
}

type captchaAuditBuffer struct{ *captchaAuditSink }

func (captchaAuditBuffer) BufferLimits() audit.BufferLimits {
	return audit.BufferLimits{MaxRecords: 1, MaxBytes: 16384, MaxBatchRecords: 1}
}
func (s *captchaAuditSink) AppendBatch(ctx context.Context, records []audit.Record) (audit.BatchResult, error) {
	result := audit.BatchResult{}
	for _, record := range records {
		appended, err := s.Append(ctx, record)
		if err != nil {
			return result, err
		}
		result.Results = append(result.Results, appended)
	}
	return result, nil
}

func TestObservedCaptchaIssuerAuditsOnlyFreshVerificationDenial(t *testing.T) {
	for _, scenario := range []string{"rejected", "binding-mismatch", "provider-error", "audit-unknown", "audit-timeout", "audit-buffered", "loss-observer-panic", "solved", "committed-replay", "denied-replay", "unknown-recovery", "foreign-attribution", "authenticated", "administrator", "cancelled", "expired", "below-score"} {
		t.Run(scenario, func(t *testing.T) {
			now := testContext().Now
			calls, writes := 0, 0
			var original CaptchaEvidenceRecord
			executor := captchaExecutor{resolve: func(_ context.Context, i CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
				switch scenario {
				case "denied-replay":
					return NewCaptchaEvidenceExecution(i, EvidenceDenied, CaptchaEvidenceRecord{})
				case "unknown-recovery":
					return NewCaptchaEvidenceExecution(i, EvidenceUnknown, CaptchaEvidenceRecord{})
				}
				if original.Reference.Reveal() != "" {
					return NewCaptchaEvidenceExecution(i, EvidenceCommitted, original)
				}
				return NewCaptchaEvidenceExecution(i, EvidenceMissing, CaptchaEvidenceRecord{})
			}, execute: func(_ context.Context, issue CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
				writes++
				var err error
				original, err = issue.Materialize(now)
				if err != nil {
					t.Fatal(err)
				}
				return NewCaptchaEvidenceExecution(issue.Intent(), EvidenceCommitted, original)
			}}
			config := captchaIssuerConfig(t, &now, executor)
			if scenario == "below-score" {
				replayConfig := captchaReplayConfig(t)
				replayConfig.Provider, replayConfig.APIProfile = "recaptcha", "classic_siteverify/v3"
				var err error
				config.Replay, err = NewCaptchaReplayPolicy(replayConfig)
				if err != nil {
					t.Fatal(err)
				}
				config.API, config.Version, config.Tier, config.ChallengeMaxAge = "classic_siteverify", "v3", "standard", 2*time.Minute
				config.Capabilities.Score = true
				threshold := 0.5
				config.ScoreThreshold = &threshold
			}
			caller, cancelCaller := context.WithCancel(context.Background())
			defer cancelCaller()
			verify := config.Verify
			config.Verify = func(ctx context.Context, r CaptchaVerificationRequest) (CaptchaObservation, error) {
				calls++
				fact, err := verify(ctx, r)
				switch scenario {
				case "binding-mismatch":
					fact.Outcome, fact.ExpiresAt = CaptchaBindingMismatch, time.Time{}
				case "provider-error":
					return fact, errors.New("synthetic-secret-provider-error")
				case "cancelled":
					cancelCaller()
					return fact, context.Canceled
				case "expired":
					// A well-formed window that has ended; an empty window is
					// an adapter fault, not an expired response.
					fact.ObservedAt, fact.ExpiresAt = now.Add(-time.Second), now
				case "below-score":
					fact.Provider, fact.APIProfile, fact.API, fact.Version, fact.Tier = "recaptcha", "classic_siteverify/v3", "classic_siteverify", "v3", "standard"
					fact.ScoreAvailable, fact.Score = true, 0.2
				case "solved", "committed-replay":
					return fact, err
				default:
					fact.Outcome, fact.ExpiresAt = CaptchaRejected, time.Time{}
				}
				return fact, err
			}
			issuer, err := NewCaptchaEvidenceIssuer(config)
			if err != nil {
				t.Fatal(err)
			}
			sink := &captchaAuditSink{fail: scenario == "audit-unknown" || scenario == "audit-buffered" || scenario == "loss-observer-panic", wait: scenario == "audit-timeout"}
			recordSink := sink
			losses := 0
			observation := CaptchaObservationConfig{Delivery: audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}, AuditTimeout: time.Second, OnLoss: func(ctx context.Context, failure *CaptchaAuditError) error {
				losses++
				if ctx.Err() != nil || failure.Record().ID() == "" || failure.CommandID() != "AQEBAQEBAQEBAQEBAQEBAQ" {
					t.Fatal("audit loss lost original reconciliation custody")
				}
				if scenario == "loss-observer-panic" {
					panic("synthetic-secret-operational-diagnostic")
				}
				return nil
			}}
			if scenario == "audit-timeout" {
				observation.AuditTimeout = 5 * time.Millisecond
			}
			if scenario == "audit-buffered" {
				recordSink = &captchaAuditSink{}
				observation.Delivery.Mode, observation.Delivery.RecoveryTimeout, observation.Delivery.Buffer = audit.DeliveryDurableBuffer, time.Second, captchaAuditBuffer{recordSink}
			}
			observed, err := NewObservedCaptchaEvidenceIssuer(issuer, observation)
			if err != nil {
				t.Fatal(err)
			}
			command := "AQEBAQEBAQEBAQEBAQEBAQ"
			flowInput := captchaFlowInput()
			flowInput.Tenant, flowInput.AnonymousFlow, flowInput.PreAuthTransaction, flowInput.ChallengeID = command, command, command, command
			if scenario == "authenticated" || scenario == "administrator" {
				flowInput.Kind, flowInput.Subject, flowInput.AnonymousFlow, flowInput.PreAuthTransaction, flowInput.Session = FlowAuthenticated, command, "", "", command
			}
			if scenario == "administrator" {
				flowInput.Kind, flowInput.Actor = FlowAdministrator, "AgICAgICAgICAgICAgICAg"
			}
			flow, err := NewFlowContext(flowInput)
			if err != nil {
				t.Fatal(err)
			}
			intent, err := issuer.Prepare(CaptchaEvidenceRequest{CommandID: command, Flow: flow}, []byte("synthetic-secret-token"))
			if err != nil {
				t.Fatal(err)
			}
			attribution := CaptchaAuditAttribution{Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, CorrelationID: identity.CommandID(command), PolicyID: command, PolicyVersion: 3}
			if scenario == "foreign-attribution" {
				attribution.Actor = audit.ActorInput{Kind: audit.ActorHuman, ID: command}
			}
			if scenario == "authenticated" {
				attribution.Actor = audit.ActorInput{Kind: audit.ActorHuman, ID: command}
			}
			if scenario == "administrator" {
				attribution.Actor = audit.ActorInput{Kind: audit.ActorHuman, ID: flowInput.Actor}
			}
			result, err := observed.Issue(caller, intent, []byte("synthetic-secret-token"), attribution)
			switch scenario {
			case "foreign-attribution":
				if !errors.Is(err, ErrInvalidEvidenceRequest) || calls != 0 || writes != 0 || len(sink.records) != 0 {
					t.Fatal("foreign attribution reached verification or audit", err)
				}
				return
			case "solved", "committed-replay":
				if err != nil || result.Outcome != EvidenceCommitted || calls != 1 || writes != 1 || len(sink.records) != 0 {
					t.Fatal("success created rejection events or lost native proof", err)
				}
				if scenario == "committed-replay" {
					replayed, replayErr := observed.Issue(context.Background(), intent, []byte("synthetic-secret-token"), attribution)
					if replayErr != nil || replayed != result || calls != 1 || writes != 1 || len(sink.records) != 0 {
						t.Fatal("committed replay reverified or duplicated an event", replayErr)
					}
				}
				return
			case "denied-replay", "unknown-recovery":
				if err != nil || calls != 0 || writes != 0 || len(sink.records) != 0 || result.Evidence.Reference.Reveal() != "" {
					t.Fatal("resolved command reverified or gained evidence", err)
				}
				return
			case "audit-unknown", "audit-timeout", "loss-observer-panic":
				var failure *CaptchaAuditError
				if !errors.Is(err, ErrCaptchaAuditUnavailable) || !errors.As(err, &failure) || failure.Record().ID() == "" || failure.AppendOutcome() != audit.AppendUnknown || result.Outcome != EvidenceDenied || result.Evidence.Reference.Reveal() != "" || writes != 0 || losses != 1 {
					t.Fatal("unknown audit lost reconciliation or produced proof", err)
				}
				if strings.Contains(err.Error(), "synthetic-secret") {
					t.Fatal("audit diagnostic leaked")
				}
				return
			case "cancelled":
				if !errors.Is(err, context.Canceled) || result.Outcome != EvidenceDenied || result.Evidence.Reference.Reveal() != "" || writes != 0 || len(sink.records) != 1 || sink.records[0].ReasonCode() != "cancelled" {
					t.Fatal("cancelled verification lost detached rejection audit", err)
				}
				return
			}
			if err != nil || result.Outcome != EvidenceDenied || result.Evidence.Reference.Reveal() != "" || calls != 1 || writes != 0 || len(recordSink.records) != 1 {
				t.Fatal("rejection was not audited without proof", err)
			}
			record := recordSink.records[0]
			wantAction := "identity.captcha.reject"
			if scenario == "binding-mismatch" {
				wantAction = "identity.captcha.detect_binding_mismatch"
			}
			if scenario == "expired" && (record.Attributes()["provider.result"] != "accepted" || record.ReasonCode() != "expired") {
				t.Fatal("original expiry rewrote provider success as provider rejection")
			}
			if scenario == "below-score" && (record.Attributes()["provider.result"] != "accepted" || record.ReasonCode() != "risk_denied") {
				t.Fatal("risk score rejection rewrote provider success")
			}
			encoded, err := audit.CanonicalJSON(record)
			if err != nil || record.Action() != wantAction || record.Attributes()["identity.profile"] != "identity.security.v1" || record.Attributes()["command.id"] != command || record.Subject().ID() != command || record.Context().TenantID() != command || strings.Contains(string(encoded), "synthetic-secret") || strings.Contains(string(encoded), "example.com") {
				t.Fatal("rejection lost exact safe command attribution", err)
			}
			if scenario == "rejected" {
				second, secondErr := observed.Issue(caller, intent, []byte("synthetic-secret-token"), attribution)
				if secondErr != nil || second.Outcome != EvidenceDenied || calls != 2 || writes != 0 || len(sink.records) != 2 || sink.records[0].ID() == sink.records[1].ID() {
					t.Fatal("repeated Missing intent was not audited as a second actual attempt", secondErr)
				}
			}
		})
	}
}
