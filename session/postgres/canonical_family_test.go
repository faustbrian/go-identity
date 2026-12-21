package postgres

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func canonicalFamilyIntentFixture(t testing.TB) (identity.CommandBinding, replayEvidence, identity.LifecycleEventID) {
	t.Helper()
	op := session.CanonicalRevokeFamilyOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AgICAgICAgICAgICAgICAg", UserID: "AwMDAwMDAwMDAwMDAwMDAw",
		ActorID: "BAQEBAQEBAQEBAQEBAQEBA", ActorKind: authorization.SubjectServiceAccount, RecordID: "BQUFBQUFBQUFBQUFBQUFBQ",
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "session-policy", PolicyVersion: 1, CorrelationID: "BgYGBgYGBgYGBgYGBgYGBg"}
	proof := replayEvidence{user: b.UserID, family: b.RecordID, version: 7, lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}},
		rotation: "BwcHBwcHBwcHBwcHBwcHBw", source: [32]byte{2}, expires: time.Date(2026, 12, 22, 0, 0, 0, 123000, time.UTC)}
	return b, proof, "CAgICAgICAgICAgICAgICA"
}

func canonicalFamilyEnvelope(t testing.TB) identity.LifecycleEnvelopeV1 {
	t.Helper()
	b, proof, event := canonicalFamilyIntentFixture(t)
	e, err := identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: event, CommandID: b.CommandID, TenantID: b.TenantID, Schema: identity.LifecycleSessionFamilyRevokedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateSessionFamilyV1, AggregateID: identity.SubjectID(b.RecordID), AggregateVersion: proof.version + 1,
		Actor: identity.LifecycleActorV1{Kind: b.ActorKind, ID: identity.SubjectID(b.ActorID)}, PolicyVersion: b.PolicyVersion,
		CorrelationID: identity.CommandID(b.CorrelationID), OccurredAtMicroseconds: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC).UnixMicro(),
		SessionFamilyRevoked: identity.LifecycleSessionFamilyRevokedPayloadV1{BeforeVersion: proof.version},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestCanonicalFamilyReplayRetainsExactOriginalSourceAndEvent(t *testing.T) {
	b, proof, event := canonicalFamilyIntentFixture(t)
	command, err := mapCanonicalFamilyReplay(b, proof, event)
	if err != nil {
		t.Fatal(err)
	}
	spec, source, err := nativeCanonicalFamilyReplay(command)
	if err != nil || spec.Binding != b || spec.EventID != event || spec.ExpectedVersion != proof.version || source != proof {
		t.Fatal("selected mapping changed original lineage, expiry or event", err)
	}
	raw, err := session.NewCanonicalRevokeFamilyCommand(b, proof.version, event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MapCommand(raw); err == nil {
		t.Fatal("raw family command acquired guarded execution authority")
	}
	if _, err := nativeReplayEvidence(command); err == nil {
		t.Fatal("canonical family downgraded to legacy replay evidence")
	}
	legacy := b
	legacy.SchemaID = session.RevokeFamilyOperation().SchemaID
	old, err := mapReplayEvidence(legacy, proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := nativeCanonicalFamilyReplay(old); err == nil {
		t.Fatal("legacy family acquired canonical event authority")
	}
	fields, _ := command.Feature()
	for _, mode := range []string{"missing event", "wrong event", "command alias", "missing provenance", "unknown provenance", "human actor", "wrong actor", "zero version", "zero digest", "noncanonical expiry"} {
		t.Run(mode, func(t *testing.T) {
			changed, _ := identity.NewFeatureCommand(fields)
			s, _ := changed.Feature()
			if mode == "human actor" {
				s.Binding.ActorKind = authorization.SubjectUser
			}
			if mode == "wrong actor" {
				s.Binding.ActorID = "other-actor"
			}
			for i := range s.Fields {
				f := &s.Fields[i]
				switch {
				case mode == "missing event" && f.Name == "lifecycle.event-id":
					s.Fields = append(s.Fields[:i], s.Fields[i+1:]...)
				case mode == "wrong event" && f.Name == "lifecycle.event-id":
					f.Value.Text = "invalid"
				case mode == "command alias" && f.Name == "lifecycle.event-id":
					f.Value.Text = string(b.CommandID)
				case mode == "missing provenance" && f.Name == "replay.source.digest":
					s.Fields = append(s.Fields[:i], s.Fields[i+1:]...)
				case mode == "unknown provenance" && f.Name == "replay.source.digest":
					f.Name = "unknown"
				case mode == "zero version" && f.Name == "expected.version":
					f.Value.Uint64 = 0
				case mode == "zero digest" && f.Name == "replay.source.digest":
					f.Value.Bytes = make([]byte, 32)
				case mode == "noncanonical expiry" && f.Name == "replay.expires-at":
					f.Value.Text = proof.expires.Format(time.RFC3339)
				}
				if len(s.Fields) != len(fields.Fields) {
					break
				}
			}
			changed, err := identity.NewFeatureCommand(s)
			if err == nil {
				if _, _, err := nativeCanonicalFamilyReplay(changed); err == nil {
					t.Fatal("changed or incomplete guarded source admitted")
				}
			}
		})
	}
}

func TestCanonicalFamilyCaptureRequiresActualStagedEvent(t *testing.T) {
	b, proof, eventID := canonicalFamilyIntentFixture(t)
	envelope := canonicalFamilyEnvelope(t)
	s := envelope.Record()
	event := kernel.StagedLifecycle{ID: "transport", CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID,
		OperationID: b.OperationID, EventType: string(s.Schema), SubjectType: "session_family", SubjectID: b.RecordID, BeforeVersion: 7, AfterVersion: 8,
		OccurredAt: time.UnixMicro(s.OccurredAtMicroseconds).UTC(), CanonicalEnvelope: envelope}
	command, _ := session.NewCanonicalRevokeFamilyCommand(b, proof.version, eventID)
	spec, _ := command.CanonicalRevokeFamily()
	id, digest, err := canonicalFamilyCacheCapture(spec, []kernel.StagedLifecycle{event})
	wire, _ := envelope.MarshalBinary()
	wantID, _ := base64.RawURLEncoding.DecodeString(string(eventID))
	if err != nil || string(id) != string(wantID) || digest != sha256.Sum256(wire) {
		t.Fatal("actual original staged event not retained", err)
	}
	for name, edit := range map[string]func(*kernel.StagedLifecycle){
		"foreign user":         func(e *kernel.StagedLifecycle) { e.UserID = "foreign" },
		"foreign family":       func(e *kernel.StagedLifecycle) { e.SubjectID = "foreign" },
		"foreign tenant":       func(e *kernel.StagedLifecycle) { e.TenantID = "foreign" },
		"wrong version":        func(e *kernel.StagedLifecycle) { e.AfterVersion++ },
		"single-session event": func(e *kernel.StagedLifecycle) { e.EventType = "session.revoked.v1" },
		"missing envelope":     func(e *kernel.StagedLifecycle) { e.CanonicalEnvelope = identity.LifecycleEnvelopeV1{} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := event
			edit(&changed)
			if _, _, err := canonicalFamilyCacheCapture(spec, []kernel.StagedLifecycle{changed}); err == nil {
				t.Fatal("conflicting staged family event retained")
			}
		})
	}
}

func TestCanonicalFamilyExecutionRequiresSelectedConfiguredServiceActor(t *testing.T) {
	b, proof, event := canonicalFamilyIntentFixture(t)
	command, err := mapCanonicalFamilyReplay(b, proof, event)
	if err != nil {
		t.Fatal(err)
	}
	repository := &Repository{canonicalFamilyActor: b.ActorID}
	plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: repository.Descriptor(), Operation: session.CanonicalRevokeFamilyOperation()}, SubjectType: "session_family",
		Lifecycle: &kernel.LifecyclePlan{EventType: string(identity.LifecycleSessionFamilyRevokedV1), BeforeVersion: 7, AfterVersion: 8, CanonicalEventID: event},
		Audits:    []kernel.AuditPlan{{EventType: "identity.session.revoke", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected"}}}
	if err := repository.ValidateFeatureCommand(command, plan); err != nil {
		t.Fatal("exact selected guard intent rejected", err)
	}
	for _, owner := range []*Repository{nil, {}, {canonicalFamilyActor: "CQkJCQkJCQkJCQkJCQkJCQ"}} {
		if err := owner.ValidateFeatureCommand(command, plan); err == nil {
			t.Fatal("unselected or different actor acquired canonical family execution")
		}
	}
	plan.Audits[0].RetentionClass = "standard"
	if err := repository.ValidateFeatureCommand(command, plan); err == nil {
		t.Fatal("guarded family lost protected audit")
	}
	if unknown := unknownFamilyReplay(b); unknown.Feature == nil || unknown.Feature.Operation != session.CanonicalRevokeFamilyOperation() {
		t.Fatal("unknown selected outcome downgraded its operation")
	}
}
