package postgres

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestRiskEpochUnavailableLifecycleMetadataProjection(t *testing.T) {
	s := identity.LifecycleEnvelopeSpecV1{EventID: "BQUFBQUFBQUFBQUFBQUFBQ", Schema: identity.LifecycleRiskEpochUnavailableV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateRiskVelocityEpochV1, AggregateID: "AQEBAQEBAQEBAQEBAQEBAQ", AggregateVersion: 2,
		TenantID: "AgICAgICAgICAgICAgICAg", CommandID: "BAQEBAQEBAQEBAQEBAQEBA", OccurredAtMicroseconds: 1797724800000000, PolicyVersion: 9,
		Actor: identity.LifecycleActorV1{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"}, CorrelationID: "BAQEBAQEBAQEBAQEBAQEBA",
		EpochUnavailable: identity.LifecycleRiskEpochUnavailablePayloadV1{BeforeVersion: 1}}
	e, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewRiskEpochUnavailableLifecycle(e)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.StagedLifecycle()
	if err != nil || r.ID != lifecycleEventID(s.CommandID, 0) || r.ID == string(s.EventID) || r.ID == string(s.CommandID) || r.OperationID != "identity.risk_valkey.mark_unavailable" || r.SubjectType != "risk_velocity_epoch" || r.SubjectID != string(s.AggregateID) || r.EventType != string(s.Schema) || r.CommandID != s.CommandID || r.TenantID != s.TenantID || r.EventIndex != 0 || r.BeforeVersion != 1 || r.AfterVersion != 2 || r.OccurredAt.UnixMicro() != s.OccurredAtMicroseconds || r.CanonicalEnvelope.Record() != s || r.UserID != "" || r.CascadeID != "" || r.CascadeGeneration != 0 {
		t.Fatal("metadata projection invented authority or changed canonical binding", err)
	}
	if _, err := json.Marshal(p); err == nil || fmt.Sprintf("%#v", p) != "postgres.RiskEpochUnavailableLifecycle(redacted)" {
		t.Fatal("metadata projection leaked")
	}
	if _, err := (RiskEpochUnavailableLifecycle{}).StagedLifecycle(); err == nil {
		t.Fatal("zero metadata projection accepted")
	}
	s.Schema = identity.LifecycleRiskEpochPublishedV1
	s.EpochUnavailable = identity.LifecycleRiskEpochUnavailablePayloadV1{}
	s.EpochPublished.BeforeVersion = 1
	published, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRiskEpochUnavailableLifecycle(published); err == nil {
		t.Fatal("publication admitted as unavailable transition")
	}
}
