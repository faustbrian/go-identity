package postgres

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestRiskReplayCompletedLifecycleMetadataProjection(t *testing.T) {
	s := identity.LifecycleEnvelopeSpecV1{EventID: "BQUFBQUFBQUFBQUFBQUFBQ", Schema: identity.LifecycleRiskReplayCompletedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateRiskVelocityReplayV1, AggregateID: "AQEBAQEBAQEBAQEBAQEBAQ", AggregateVersion: 7,
		TenantID: "AgICAgICAgICAgICAgICAg", CommandID: "BAQEBAQEBAQEBAQEBAQEBA", OccurredAtMicroseconds: 1797724800000000, PolicyVersion: 9,
		Actor: identity.LifecycleActorV1{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"}, CorrelationID: "BAQEBAQEBAQEBAQEBAQEBA",
		ReplayCompleted: identity.LifecycleRiskReplayCompletedPayloadV1{Completed: true}}
	e, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewRiskReplayCompletedLifecycle(e)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.StagedLifecycle()
	if err != nil || r.ID != lifecycleEventID(s.CommandID, 0) || r.ID == string(s.EventID) || r.ID == string(s.CommandID) ||
		r.OperationID != "identity.risk_valkey.complete_replay" || r.SubjectType != "risk_velocity_replay" || r.SubjectID != string(s.AggregateID) ||
		r.EventType != string(s.Schema) || r.CommandID != s.CommandID || r.TenantID != s.TenantID || r.EventIndex != 0 ||
		r.BeforeVersion != 0 || r.AfterVersion != 7 || r.OccurredAt.UnixMicro() != s.OccurredAtMicroseconds || r.CanonicalEnvelope.Record() != s ||
		r.UserID != "" || r.CascadeID != "" || r.CascadeGeneration != 0 {
		t.Fatal("metadata projection invented authority or changed canonical binding", err)
	}
	if _, err := json.Marshal(p); err == nil || fmt.Sprintf("%#v", p) != "postgres.RiskReplayCompletedLifecycle(redacted)" {
		t.Fatal("metadata projection leaked")
	}
	if _, err := (RiskReplayCompletedLifecycle{}).StagedLifecycle(); err == nil {
		t.Fatal("zero metadata projection accepted")
	}
	if _, err := NewRiskReplayCompletedLifecycle(identity.LifecycleEnvelopeV1{}); err == nil {
		t.Fatal("zero envelope accepted")
	}
	s.Schema, s.AggregateKind = identity.LifecycleRiskEpochPublishedV1, identity.LifecycleAggregateRiskVelocityEpochV1
	s.ReplayCompleted = identity.LifecycleRiskReplayCompletedPayloadV1{}
	s.EpochPublished.BeforeVersion = 6
	published, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRiskReplayCompletedLifecycle(published); err == nil {
		t.Fatal("epoch publication admitted as replay completion")
	}
}
