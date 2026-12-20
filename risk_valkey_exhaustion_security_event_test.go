package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
)

func riskValkeyExhaustionInput(t *testing.T) RiskValkeyExhaustionEventInput {
	t.Helper()
	command, err := NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return RiskValkeyExhaustionEventInput{OccurredAt: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), TenantID: TenantID(command), AttemptID: SubjectID(command), CommandID: command, CorrelationID: command, WorkerActorID: SubjectID(command), PolicyID: string(command), PolicyVersion: 3}
}

func TestRiskValkeyExhaustionCanonicalEvent(t *testing.T) {
	i := riskValkeyExhaustionInput(t)
	b, err := NewIdentitySecurityEventV1(testWall(i.OccurredAt.Add(time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	record, err := b.BuildRiskValkeyExhaustion(context.Background(), i)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := audit.CanonicalJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := audit.ParseCanonicalJSON(raw, audit.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	a := parsed.Attributes()
	if parsed.Action() != "identity.risk_valkey.exhaust_window" || parsed.Outcome() != audit.OutcomeSucceeded || parsed.ReasonCode() != "completed" || parsed.Subject().Type() != "risk_velocity_attempt" || parsed.Subject().ID() != string(i.AttemptID) || parsed.Actor().Kind() != audit.ActorSystem || parsed.Actor().ID() != string(i.WorkerActorID) || parsed.Policy().Version != "3" || !record.RedactionApplied() || !parsed.Changes().Redacted() || parsed.Changes().NoChange() || parsed.Description() != "" || len(a) != 5 || a["identity.profile"] != "identity.security.v1" || a["command.id"] != string(i.CommandID) || a["retention.class"] != "protected" || a["aggregate.type"] != "risk_velocity_attempt" || a["aggregate.id"] != string(i.AttemptID) || !parsed.OccurredAt().Equal(i.OccurredAt) || !parsed.RecordedAt().Equal(i.OccurredAt.Add(time.Second)) {
		t.Fatal("canonical exhaustion event fabricated provider, generation or native diagnostics")
	}
}

func TestRiskValkeyExhaustionEventRejectsUnsafeAttribution(t *testing.T) {
	i := riskValkeyExhaustionInput(t)
	other, err := NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewIdentitySecurityEventV1(testWall(i.OccurredAt))
	if err != nil {
		t.Fatal(err)
	}
	for _, alter := range []func(*RiskValkeyExhaustionEventInput){
		func(i *RiskValkeyExhaustionEventInput) { i.AttemptID = "raw-namespace-or-key" },
		func(i *RiskValkeyExhaustionEventInput) { i.WorkerActorID = "worker@example.invalid" },
		func(i *RiskValkeyExhaustionEventInput) { i.CommandID = "" },
		func(i *RiskValkeyExhaustionEventInput) { i.CommandID = other },
		func(i *RiskValkeyExhaustionEventInput) { i.PolicyVersion = 0 },
		func(i *RiskValkeyExhaustionEventInput) { i.OccurredAt = i.OccurredAt.In(time.FixedZone("other", 60)) },
	} {
		invalid := i
		alter(&invalid)
		if r, err := b.BuildRiskValkeyExhaustion(context.Background(), invalid); !errors.Is(err, ErrInvalidSecurityEvent) || r.ID() != "" {
			t.Fatal("unsafe exhaustion event attribution admitted", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r, err := b.BuildRiskValkeyExhaustion(ctx, i); !errors.Is(err, context.Canceled) || r.ID() != "" {
		t.Fatal("cancelled event exposed a usable record", err)
	}
}
