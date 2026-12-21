package session

import (
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// CanonicalRevokeFamilyCommandSpec is structural intent for one original family
// transition and its independently supplied canonical event. It grants no caller
// authority, publication receipt, current family observation or execution right.
type CanonicalRevokeFamilyCommandSpec struct {
	Binding         identity.CommandBinding
	ExpectedVersion uint64
	EventID         identity.LifecycleEventID
}

// CanonicalRevokeFamilyOperation preserves the original family revoke purpose
// while selecting a distinct exact-event command schema. This declaration alone
// does not select native execution, a lifecycle writer or a cache consumer.
func CanonicalRevokeFamilyOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.revoke-family", SchemaID: "session-family-revoke-canonical", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// NewCanonicalRevokeFamilyCommand freezes the supplied original event ID and
// exact family binding/version without minting an ID or emitting an event.
// The event must be valid and distinct from CommandID. Family scope and checked
// successor semantics are exactly those of NewRevokeFamilyCommand; native
// ownership, current authorization and same-Work effects remain their owners'.
// Legacy projections cannot silently discard the selected event identity.
func NewCanonicalRevokeFamilyCommand(binding identity.CommandBinding, expected uint64, event identity.LifecycleEventID) (SessionCommand, error) {
	parsed, err := identity.ParseLifecycleEventID(string(event))
	if err != nil || string(parsed) == string(binding.CommandID) || binding.ValidateFor(CanonicalRevokeFamilyOperation()) != nil {
		return SessionCommand{}, ErrInvalidSessionCommand
	}
	legacy := binding
	op := RevokeFamilyOperation()
	legacy.OperationID, legacy.SchemaID, legacy.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	if _, err := NewRevokeFamilyCommand(legacy, expected); err != nil {
		return SessionCommand{}, ErrInvalidSessionCommand
	}
	return SessionCommand{canonicalRevokeFamily: &CanonicalRevokeFamilyCommandSpec{
		Binding: cloneCommandBinding(binding), ExpectedVersion: expected,
		EventID: identity.LifecycleEventID(strings.Clone(string(parsed))),
	}}, nil
}

// CanonicalRevokeFamily returns an owned selected intent projection, never
// evidence of authentication, family ownership, publication or durable commit.
// Zero and every other command variant return false.
func (c SessionCommand) CanonicalRevokeFamily() (CanonicalRevokeFamilyCommandSpec, bool) {
	if c.canonicalRevokeFamily == nil || c.issue != nil || c.revokeFamily != nil || c.revokeOne != nil || c.canonicalRevokeOne != nil || c.revokeSet != nil || c.rotation != nil || c.update != nil {
		return CanonicalRevokeFamilyCommandSpec{}, false
	}
	return *c.canonicalRevokeFamily, true
}
