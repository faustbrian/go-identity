package session

import (
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// RevokeOneCommandSpec targets one exact session with its original complete
// authority snapshot and positive version. Binding.RecordID is the session ID,
// never the family ID. This structural projection grants no caller authority.
// A durable owner must compare current ownership/version and revoke only this
// session, leaving sibling records and family authority unchanged.
type RevokeOneCommandSpec struct {
	Binding identity.CommandBinding
	Session Session
}

// RevokeOneOperation identifies the single-session native transition. It is
// distinct from family revocation and carries no execution or HTTP authority.
func RevokeOneOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.revoke-one", SchemaID: "session-revoke-one", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// NewRevokeOneCommand binds an immutable original target record to the exact
// tenant, effective user and session. Its version must have a representable
// successor. Structural records, including expired records, are not admission:
// the owning service must independently authenticate the caller and authorize
// the target, then recheck all applicable current authorities atomically with
// revocation, audit, lifecycle and retained command recovery. No fresh-login
// requirement is added here. Public logout idempotency belongs to the service;
// neither a missing nor an already-revoked row permits a second transition.
func NewRevokeOneCommand(b identity.CommandBinding, s Session) (SessionCommand, error) {
	spec, err := s.Bindings()
	if err != nil || b.ValidateFor(RevokeOneOperation()) != nil || b.TenantID != spec.TenantID || b.UserID != spec.UserID || b.RecordID != spec.SessionID || spec.Version == ^uint64(0) {
		return SessionCommand{}, ErrInvalidSessionCommand
	}
	return SessionCommand{revokeOne: &RevokeOneCommandSpec{Binding: cloneCommandBinding(b), Session: s}}, nil
}

// RevokeOne returns a caller-owned scalar projection preserving the original
// immutable session. False means zero or another command variant. It is never
// evidence that revocation committed or that the caller owns the target.
func (c SessionCommand) RevokeOne() (RevokeOneCommandSpec, bool) {
	if c.revokeOne == nil || c.issue != nil || c.revokeFamily != nil || c.revokeSet != nil {
		return RevokeOneCommandSpec{}, false
	}
	return *c.revokeOne, true
}

// CanonicalRevokeOneCommandSpec is the explicit canonical-event intent for one
// exact original target. EventID must be retained together with Binding and the
// complete unchanged Session in the future native fingerprint. It is not a
// publication receipt, authentication evidence or an execution capability.
type CanonicalRevokeOneCommandSpec struct {
	Binding identity.CommandBinding
	Session Session
	EventID identity.LifecycleEventID
}

// CanonicalRevokeOneOperation retains the original revoke-one operation/purpose
// while selecting a separate canonical-event schema and closed command variant.
// Existing native mappers do not execute this profile; publication requires its
// separately implemented native/outbox owners.
func CanonicalRevokeOneOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.revoke-one", SchemaID: "session-revoke-one-canonical", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// NewCanonicalRevokeOneCommand freezes the supplied original event identity,
// distinct from the original command ID, without allocating an ID or emitting
// an event. Invalid selected input returns only ErrInvalidSessionCommand.
//
// Target scope, complete source and version-successor checks are exactly those
// of NewRevokeOneCommand. Expired structural records remain eligible intent,
// not admission: the future native owner must enforce the same independent
// caller/target authority, atomic fences and original validity policy. The legacy
// constructor and projection are unchanged; no native encoding is added here.
// This value cannot be projected as legacy revocation to silently lose EventID.
func NewCanonicalRevokeOneCommand(b identity.CommandBinding, source Session, eventID identity.LifecycleEventID) (SessionCommand, error) {
	parsed, err := identity.ParseLifecycleEventID(string(eventID))
	if err != nil || string(parsed) == string(b.CommandID) || b.ValidateFor(CanonicalRevokeOneOperation()) != nil {
		return SessionCommand{}, ErrInvalidSessionCommand
	}
	// Reuse the exact original structural target checks without replacing the
	// selected binding retained below or introducing a second admission policy.
	legacyBinding := b
	op := RevokeOneOperation()
	legacyBinding.OperationID, legacyBinding.SchemaID, legacyBinding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	if _, err := NewRevokeOneCommand(legacyBinding, source); err != nil {
		return SessionCommand{}, ErrInvalidSessionCommand
	}
	return SessionCommand{canonicalRevokeOne: &CanonicalRevokeOneCommandSpec{
		Binding: cloneCommandBinding(b), Session: source,
		EventID: identity.LifecycleEventID(strings.Clone(string(parsed))),
	}}, nil
}

// CanonicalRevokeOne returns an owned selected intent projection, including the
// original event identity. False means zero or another command variant. It
// grants no publication, execution, target ownership or session authority.
func (c SessionCommand) CanonicalRevokeOne() (CanonicalRevokeOneCommandSpec, bool) {
	if c.canonicalRevokeOne == nil || c.issue != nil || c.revokeOne != nil || c.revokeFamily != nil || c.revokeSet != nil || c.rotation != nil || c.update != nil {
		return CanonicalRevokeOneCommandSpec{}, false
	}
	return *c.canonicalRevokeOne, true
}
