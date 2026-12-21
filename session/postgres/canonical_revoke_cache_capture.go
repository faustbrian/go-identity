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

// Capture uses only the actual canonical receipt already persisted by the
// outbox phase on this Work. LIFECYCLE_CASCADES requires exact event identity;
// a post-commit caller envelope must not choose the native retained identity.
func (r *Repository) retainCanonicalSessionCacheEvent(ctx context.Context, w kernel.Work, one revokeOneScope) error {
	events, err := w.StagedLifecycle()
	if err != nil {
		return err
	}
	event, digest, err := canonicalSessionCacheCapture(one, events)
	if err != nil {
		return err
	}
	b := one.binding
	spec, err := one.target.Bindings()
	if err != nil {
		return err
	}
	command, bindingDigest := revocationEvidence(b, kernel.LifecyclePlan{BeforeVersion: spec.Version, AfterVersion: spec.Version + 1})
	changed, err := w.Exec(ctx, canonicalSessionCacheCaptureSQL(r.schema), string(b.TenantID), command, event, digest[:], b.OperationID, b.RecordID,
		strconv.FormatUint(spec.Version, 10), strconv.FormatUint(spec.Version+1, 10), bindingDigest[:])
	if err != nil {
		return err
	}
	if changed != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func canonicalSessionCacheCaptureSQL(schema string) string {
	return `UPDATE ` + schema + `.session_revocations
 SET canonical_event_id=$3,canonical_event_digest=$4
 WHERE tenant_id=$1 AND command_id=$2 AND purpose=$5 AND session_id=$6
 AND before_version=$7::text::numeric AND after_version=$8::text::numeric AND binding_digest=$9
 AND canonical_event_id IS NULL AND canonical_event_digest IS NULL`
}

func canonicalSessionCacheCapture(one revokeOneScope, events []kernel.StagedLifecycle) ([]byte, [32]byte, error) {
	invalid := identity.InvalidInputError{Field: "session_canonical_cache_event"}
	spec, err := one.target.Bindings()
	if err != nil || one.operation != session.CanonicalRevokeOneOperation() || len(events) != 1 {
		return nil, [32]byte{}, invalid
	}
	event := events[0]
	s := event.CanonicalEnvelope.Record()
	b := one.binding
	sameNativeTarget := spec.TenantID == b.TenantID && spec.UserID == b.UserID && spec.SessionID == b.RecordID
	sameCanonicalScope := event.CanonicalEnvelope.Valid() && s.Schema == identity.LifecycleSessionRevokedV1 &&
		s.EventID == one.eventID && s.CommandID == b.CommandID && s.TenantID == b.TenantID &&
		s.AggregateKind == identity.LifecycleAggregateSessionV1 && string(s.AggregateID) == b.RecordID
	sameCanonicalAdmission := s.Actor.Kind == b.ActorKind && s.Actor.ID == identity.SubjectID(b.ActorID) &&
		s.PolicyVersion == b.PolicyVersion && s.CorrelationID == identity.CommandID(b.CorrelationID)
	sameStagedScope := event.CommandID == b.CommandID && event.TenantID == b.TenantID && event.UserID == b.UserID &&
		event.OperationID == one.operation.OperationID && event.SubjectType == "session" && event.SubjectID == b.RecordID &&
		event.EventType == string(identity.LifecycleSessionRevokedV1) && event.EventIndex == 0
	sameTransition := spec.Version < ^uint64(0) && s.SessionRevoked.BeforeVersion == spec.Version && s.AggregateVersion == spec.Version+1 &&
		event.BeforeVersion == spec.Version && event.AfterVersion == spec.Version+1 && event.OccurredAt.UnixMicro() == s.OccurredAtMicroseconds
	if !sameNativeTarget || !sameCanonicalScope || !sameCanonicalAdmission || !sameStagedScope || !sameTransition || event.CascadeID != "" || event.CascadeGeneration != 0 {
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
