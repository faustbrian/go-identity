package passwordpostgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	audit "github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

type clockRiskBoundary struct{}

func (clockRiskBoundary) Mutate(_ context.Context, c risk.CounterCommand) (risk.CounterResult, error) {
	b := c.Bindings()
	var counters []risk.Counter
	for _, target := range b.Targets {
		counters = append(counters, risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: b.PreparedAt, WindowStartedAt: b.PreparedAt, WindowExpiresAt: b.PreparedAt.Add(b.Window)})
	}
	return risk.NewCounterResult(c, risk.CounterCommitted, counters)
}
func (clockRiskBoundary) Append(_ context.Context, r audit.Record) (audit.AppendResult, error) {
	return audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted}, nil
}
func (clockRiskBoundary) AppendBatch(context.Context, []audit.Record) (audit.BatchResult, error) {
	return audit.BatchResult{}, errors.New("unexpected batch")
}

// clockAdmission prepares a genuine authentication admission on an
// application clock fixed at prepared.
func clockAdmission(t *testing.T, prepared time.Time) risk.AuthenticationAdmission {
	t.Helper()
	clock := func() time.Time { return prepared }
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
		{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"status", "velocity"}},
		{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"status", "velocity"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{71}, 32))
	counters, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Store: clockRiskBoundary{}, Clock: clock, Timeout: time.Second, Keys: []risk.CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	policyID, _ := identity.NewCommandID()
	evaluator, err := risk.NewEvaluator(risk.EvaluatorConfig{Policy: policy, Clock: clock, Timeout: time.Second, Counters: &counters, Sources: []risk.Source{{Name: "status", Version: "clock-test-v1", Timeout: time.Second, Read: func(_ context.Context, c risk.Context) (risk.Signal, error) {
		return risk.Signal{Tenant: c.Tenant, Operation: c.Operation, Attempt: c.Attempt, Name: "status", State: risk.SignalClean, Trust: risk.ServerVerified, ObservedAt: c.Now, ExpiresAt: c.Now.Add(30 * time.Second)}, nil
	}}}, DecisionAudit: &risk.DecisionAuditConfig{PolicyID: string(policyID), Timeout: time.Second, Delivery: audit.RecorderConfig{Sink: clockRiskBoundary{}, Mode: audit.DeliveryFailClosed}, OnLoss: func(context.Context, risk.DecisionDelivery) error { return nil }}})
	if err != nil {
		t.Fatal(err)
	}
	evidence, _ := risk.NewEvidenceKey(1, bytes.Repeat([]byte{72}, 32), bytes.Repeat([]byte{73}, 32))
	custody, err := risk.NewAuthenticationAdmissionCustody(risk.AuthenticationAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: "clock-test-v1", Keys: []risk.EvidenceKey{evidence}})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	scope := risk.Context{Tenant: "AAAAAAAAAAAAAAAAAAAAAQ", Operation: "identity.password.signin", Attempt: string(id)}
	subject := risk.Subject{Network: "192.0.2.1", Device: "device", IdentifierDigest: strings.Repeat("ab", 32)}
	result, err := evaluator.Evaluate(context.Background(), risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing, Subject: subject, Attribution: &risk.DecisionAttribution{CommandID: id, CorrelationID: id, Actor: audit.ActorInput{Kind: audit.ActorAnonymous}, Subject: identity.SecurityAuthenticationAttempt, SubjectID: string(id)}})
	if err != nil {
		t.Fatal(err, errors.Unwrap(err))
	}
	admission, err := custody.Prepare(context.Background(), result, scope, subject)
	if err != nil {
		t.Fatal(err)
	}
	return admission
}

func TestCheckAuthenticationAcrossJudgesApplicationAdmissionOnDatabaseTime(t *testing.T) {
	prepared := time.Now().UTC().Truncate(time.Microsecond)
	admission := clockAdmission(t, prepared)
	for _, tc := range acrossClockCases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkAuthenticationAcross(context.Background(), admission, prepared.Add(-tc.lead))
			if tc.admitted && err != nil {
				t.Fatal("admission within the maximum lead was refused", err)
			}
			if !tc.admitted && !errors.Is(err, risk.ErrInvalidAuthenticationAdmission) {
				t.Fatal("admission beyond the maximum lead was not refused", err)
			}
		})
	}
	// The admission's own expiry is still judged on the reading clock.
	if checkAuthenticationAcross(context.Background(), admission, prepared.Add(time.Hour)) == nil {
		t.Fatal("expired admission was admitted")
	}
	if checkAuthenticationAcross(context.Background(), risk.AuthenticationAdmission{}, prepared) == nil {
		t.Fatal("zero admission was admitted")
	}
}
