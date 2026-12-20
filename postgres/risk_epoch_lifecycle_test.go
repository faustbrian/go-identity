package postgres

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestRiskEpochPublicationLifecycleMetadataProjection(t *testing.T) {
	s := identity.LifecycleEnvelopeSpecV1{EventID: "BQUFBQUFBQUFBQUFBQUFBQ", Schema: identity.LifecycleRiskEpochPublishedV1, SchemaMajor: 1, AggregateKind: identity.LifecycleAggregateRiskVelocityEpochV1,
		AggregateID: "AQEBAQEBAQEBAQEBAQEBAQ", AggregateVersion: 8, TenantID: "AgICAgICAgICAgICAgICAg", CommandID: "BAQEBAQEBAQEBAQEBAQEBA", OccurredAtMicroseconds: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC).UnixMicro(), PolicyVersion: 9,
		Actor: identity.LifecycleActorV1{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"}, CorrelationID: "BAQEBAQEBAQEBAQEBAQEBA", EpochPublished: identity.LifecycleRiskEpochPublishedPayloadV1{BeforeVersion: 7}}
	e, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewRiskEpochPublicationLifecycle(e)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.StagedLifecycle()
	if err != nil || r.ID != lifecycleEventID(s.CommandID, 0) || r.ID == string(s.EventID) || r.ID == string(s.CommandID) || r.SubjectType != "risk_velocity_epoch" || r.SubjectID != string(s.AggregateID) || r.EventType != string(s.Schema) || r.CommandID != s.CommandID || r.TenantID != s.TenantID || r.BeforeVersion != 7 || r.AfterVersion != 8 || r.OccurredAt.UnixMicro() != s.OccurredAtMicroseconds || r.CanonicalEnvelope.Record() != s || r.UserID != "" || r.CascadeID != "" || r.CascadeGeneration != 0 {
		t.Fatal("metadata projection invented authority or changed canonical binding", err)
	}
	if _, err := json.Marshal(p); err == nil || fmt.Sprintf("%#v", p) != "postgres.RiskEpochPublicationLifecycle(redacted)" {
		t.Fatal("projection leaked pseudonymous metadata")
	}
	if _, err := (RiskEpochPublicationLifecycle{}).StagedLifecycle(); err == nil {
		t.Fatal("zero projection became valid")
	}
	s.Schema, s.AggregateKind, s.AggregateVersion = identity.LifecycleIdentityCreatedV1, identity.LifecycleAggregateIdentityV1, 1
	s.EpochPublished = identity.LifecycleRiskEpochPublishedPayloadV1{}
	s.Payload.Status = identity.StatusActive
	creation, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRiskEpochPublicationLifecycle(creation); err == nil {
		t.Fatal("generic canonical arm entered risk publication writer")
	}
}
