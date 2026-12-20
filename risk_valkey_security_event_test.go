package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
)

func riskValkeyUnavailableInput(t *testing.T) RiskValkeyUnavailableEventInput {
	t.Helper()
	command, err := NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return RiskValkeyUnavailableEventInput{OccurredAt: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), TenantID: TenantID(command), EpochID: SubjectID(command), CommandID: command, CorrelationID: command, WorkerActorID: SubjectID(command), PolicyID: string(command), PolicyVersion: 3}
}

func TestRiskValkeyUnavailableCanonicalEvent(t *testing.T) {
	i := riskValkeyUnavailableInput(t)
	b, err := NewIdentitySecurityEventV1(testWall(i.OccurredAt.Add(time.Second)))
	if err != nil {
		t.Fatal(err)
	}
	record, err := b.BuildRiskValkeyUnavailable(context.Background(), i)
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
	if parsed.Action() != "identity.risk_valkey.mark_unavailable" || parsed.Outcome() != audit.OutcomeSucceeded || parsed.ReasonCode() != "completed" || parsed.Subject().Type() != "risk_velocity_epoch" || parsed.Subject().ID() != string(i.EpochID) || parsed.Actor().Kind() != audit.ActorSystem || parsed.Actor().ID() != string(i.WorkerActorID) || parsed.Policy().Version != "3" || !record.RedactionApplied() || !parsed.Changes().Redacted() || parsed.Changes().NoChange() || parsed.Description() != "" || len(a) != 5 || a["identity.profile"] != "identity.security.v1" || a["command.id"] != string(i.CommandID) || a["retention.class"] != "protected" || a["aggregate.type"] != "risk_velocity_epoch" || a["aggregate.id"] != string(i.EpochID) || !parsed.OccurredAt().Equal(i.OccurredAt) || !parsed.RecordedAt().Equal(i.OccurredAt.Add(time.Second)) {
		t.Fatal("canonical unavailable event fabricated provider, generation or native diagnostics")
	}
}

func TestRiskValkeyUnavailableEventRejectsUnsafeAttribution(t *testing.T) {
	i := riskValkeyUnavailableInput(t)
	b, err := NewIdentitySecurityEventV1(testWall(i.OccurredAt))
	if err != nil {
		t.Fatal(err)
	}
	for _, alter := range []func(*RiskValkeyUnavailableEventInput){
		func(i *RiskValkeyUnavailableEventInput) { i.EpochID = "raw-namespace-or-key" },
		func(i *RiskValkeyUnavailableEventInput) { i.WorkerActorID = "worker@example.invalid" },
		func(i *RiskValkeyUnavailableEventInput) { i.CommandID = "" },
		func(i *RiskValkeyUnavailableEventInput) { i.PolicyVersion = 0 },
		func(i *RiskValkeyUnavailableEventInput) { i.OccurredAt = i.OccurredAt.In(time.FixedZone("other", 60)) },
	} {
		invalid := i
		alter(&invalid)
		if r, err := b.BuildRiskValkeyUnavailable(context.Background(), invalid); !errors.Is(err, ErrInvalidSecurityEvent) || r.ID() != "" {
			t.Fatal("unsafe unavailable event attribution admitted", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r, err := b.BuildRiskValkeyUnavailable(ctx, i); !errors.Is(err, context.Canceled) || r.ID() != "" {
		t.Fatal("cancelled event exposed a usable record", err)
	}
}
