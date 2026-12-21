package postgres

import (
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const canonicalRevokeOneEventField = "lifecycle.event-id"

// Map only the explicitly selected original event identity and the unchanged
// existing closed target record. No ID is allocated and no new hash/codec is
// introduced: the shared command owner binds every scalar into its keyed intent.
// This does not register execution or replace current source admission.
func mapCanonicalRevokeOne(one session.CanonicalRevokeOneCommandSpec) (identity.Command, error) {
	if _, err := session.NewCanonicalRevokeOneCommand(one.Binding, one.Session, one.EventID); err != nil {
		return identity.Command{}, session.ErrInvalidSessionCommand
	}
	// Reuse the exact legacy record framing while retaining the selected binding
	// and schema in the final intent. Legacy mapping itself remains unchanged.
	legacy, err := mapRevokeSessionRecord(canonicalRevokeOneLegacyBinding(one.Binding), one.Session)
	if err != nil {
		return identity.Command{}, err
	}
	projection, _ := legacy.Feature()
	projection.Binding = one.Binding
	projection.Operation = session.CanonicalRevokeOneOperation()
	projection.Fields = append(projection.Fields, identity.FeatureField{
		Name:  canonicalRevokeOneEventField,
		Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(one.EventID)},
	})
	return identity.NewFeatureCommand(projection)
}

// Strictly reconstruct only the selected target-only vocabulary. In particular,
// a missing event, caller-admission extension, unknown source field or legacy
// schema cannot become another mode. OriginalSessionFromFields owns complete
// canonical source validation; construction never refreshes source authority.
func nativeCanonicalRevokeOne(command identity.Command) (session.SessionCommand, error) {
	deny := func() (session.SessionCommand, error) {
		return session.SessionCommand{}, session.ErrInvalidSessionCommand
	}
	projection, ok := command.Feature()
	if !ok || projection.Operation != session.CanonicalRevokeOneOperation() {
		return deny()
	}
	var eventID identity.LifecycleEventID
	foundEvent := false
	sourceFields := make([]identity.FeatureField, 0, len(projection.Fields))
	for _, field := range projection.Fields {
		if field.Name != canonicalRevokeOneEventField {
			sourceFields = append(sourceFields, field)
			continue
		}
		if foundEvent || field.Value.Kind != identity.FeatureText {
			return deny()
		}
		parsed, err := identity.ParseLifecycleEventID(field.Value.Text)
		if err != nil {
			return deny()
		}
		eventID, foundEvent = parsed, true
	}
	if !foundEvent {
		return deny()
	}
	legacy := projection
	legacy.Binding = canonicalRevokeOneLegacyBinding(projection.Binding)
	legacy.Operation = session.RevokeOneOperation()
	legacy.Fields = sourceFields
	framed, err := identity.NewFeatureCommand(legacy)
	if err != nil {
		return deny()
	}
	_, record, err := nativeRevokeSessionRecord(framed)
	if err != nil {
		return deny()
	}
	selected, err := session.NewCanonicalRevokeOneCommand(projection.Binding, record, eventID)
	if err != nil {
		return deny()
	}
	return selected, nil
}

func canonicalRevokeOneLegacyBinding(binding identity.CommandBinding) identity.CommandBinding {
	op := session.RevokeOneOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	return binding
}
