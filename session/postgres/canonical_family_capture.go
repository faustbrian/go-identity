package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func (r *Repository) retainCanonicalFamilyCacheEvent(ctx context.Context, w kernel.Work, spec session.CanonicalRevokeFamilyCommandSpec) error {
	events, err := w.StagedLifecycle()
	if err != nil {
		return err
	}
	event, digest, err := canonicalFamilyCacheCapture(spec, events)
	if err != nil {
		return err
	}
	b := spec.Binding
	command, bindingDigest := revocationEvidence(b, kernel.LifecyclePlan{BeforeVersion: spec.ExpectedVersion, AfterVersion: spec.ExpectedVersion + 1})
	changed, err := w.Exec(ctx, canonicalFamilyCacheCaptureSQL(r.schema), string(b.TenantID), command, event, digest[:], b.OperationID,
		b.RecordID, strconv.FormatUint(spec.ExpectedVersion, 10), strconv.FormatUint(spec.ExpectedVersion+1, 10), bindingDigest[:])
	if err != nil {
		return err
	}
	if changed != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func canonicalFamilyCacheCaptureSQL(schema string) string {
	return `UPDATE ` + schema + `.family_revocations
 SET canonical_event_id=$3,canonical_event_digest=$4
 WHERE tenant_id=$1 AND command_id=$2 AND purpose=$5 AND family_id=$6
 AND before_version=$7::text::numeric AND after_version=$8::text::numeric AND binding_digest=$9
 AND canonical_event_id IS NULL AND canonical_event_digest IS NULL`
}

func canonicalFamilyCacheCapture(spec session.CanonicalRevokeFamilyCommandSpec, events []kernel.StagedLifecycle) ([]byte, [32]byte, error) {
	invalid := identity.InvalidInputError{Field: "session_canonical_family_cache_event"}
	if len(events) != 1 || spec.Binding.ValidateFor(session.CanonicalRevokeFamilyOperation()) != nil {
		return nil, [32]byte{}, invalid
	}
	event, b := events[0], spec.Binding
	s := event.CanonicalEnvelope.Record()
	sameCanonical := event.CanonicalEnvelope.Valid() && s.Schema == identity.LifecycleSessionFamilyRevokedV1 && s.EventID == spec.EventID &&
		s.CommandID == b.CommandID && s.TenantID == b.TenantID && s.AggregateKind == identity.LifecycleAggregateSessionFamilyV1 && string(s.AggregateID) == b.RecordID
	sameAdmission := s.Actor.Kind == b.ActorKind && s.Actor.ID == identity.SubjectID(b.ActorID) && s.PolicyVersion == b.PolicyVersion && s.CorrelationID == identity.CommandID(b.CorrelationID)
	sameStaged := event.CommandID == b.CommandID && event.TenantID == b.TenantID && event.UserID == b.UserID && event.OperationID == b.OperationID &&
		event.SubjectType == "session_family" && event.SubjectID == b.RecordID && event.EventType == string(s.Schema) && event.EventIndex == 0
	sameTransition := spec.ExpectedVersion > 0 && spec.ExpectedVersion < ^uint64(0) && s.SessionFamilyRevoked.BeforeVersion == spec.ExpectedVersion && s.AggregateVersion == spec.ExpectedVersion+1 &&
		event.BeforeVersion == spec.ExpectedVersion && event.AfterVersion == spec.ExpectedVersion+1 && event.OccurredAt.UnixMicro() == s.OccurredAtMicroseconds
	if !sameCanonical || !sameAdmission || !sameStaged || !sameTransition || event.CascadeID != "" || event.CascadeGeneration != 0 {
		return nil, [32]byte{}, invalid
	}
	wire, err := event.CanonicalEnvelope.MarshalBinary()
	if err != nil {
		return nil, [32]byte{}, invalid
	}
	id, err := base64.RawURLEncoding.DecodeString(string(s.EventID))
	if err != nil || len(id) != 16 {
		return nil, [32]byte{}, invalid
	}
	return id, sha256.Sum256(wire), nil
}
