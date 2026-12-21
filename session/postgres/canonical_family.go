package postgres

import (
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func mapCanonicalFamilyReplay(b identity.CommandBinding, proof replayEvidence, event identity.LifecycleEventID) (identity.Command, error) {
	if b.UserID != proof.user || b.RecordID != proof.family || b.ActorKind != authorization.SubjectServiceAccount {
		return identity.Command{}, session.ErrInvalidSessionCommand
	}
	if _, err := session.NewCanonicalRevokeFamilyCommand(b, proof.version, event); err != nil {
		return identity.Command{}, err
	}
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: session.CanonicalRevokeFamilyOperation(), Fields: []identity.FeatureField{
		{Name: "expected.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: proof.version}},
		{Name: "lifecycle.event-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(event)}},
		{Name: "replay.lookup.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(proof.lookup.KeyVersion)}},
		{Name: "replay.lookup.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: proof.lookup.Sum[:]}},
		{Name: "replay.rotation-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(proof.rotation)}},
		{Name: "replay.source.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: proof.source[:]}},
		{Name: "replay.expires-at", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: proof.expires.UTC().Format(storedTimeLayout)}},
	}})
}

func nativeCanonicalFamilyReplay(command identity.Command) (session.CanonicalRevokeFamilyCommandSpec, replayEvidence, error) {
	var zero session.CanonicalRevokeFamilyCommandSpec
	spec, ok := command.Feature()
	if !ok || spec.Operation != session.CanonicalRevokeFamilyOperation() || len(spec.Fields) != 7 || spec.Binding.ActorKind != authorization.SubjectServiceAccount {
		return zero, replayEvidence{}, session.ErrInvalidSessionCommand
	}
	fields := make(map[string]identity.FeatureValue, 7)
	for _, field := range spec.Fields {
		fields[field.Name] = field.Value
	}
	valid := true
	take := func(name string, kind identity.FeatureKind) identity.FeatureValue {
		value, exists := fields[name]
		delete(fields, name)
		if !exists || value.Kind != kind {
			valid = false
		}
		return value
	}
	var proof replayEvidence
	proof.version = take("expected.version", identity.FeatureUint64).Uint64
	event := identity.LifecycleEventID(take("lifecycle.event-id", identity.FeatureText).Text)
	key := take("replay.lookup.version", identity.FeatureUint64).Uint64
	digest := take("replay.lookup.digest", identity.FeatureBytes).Bytes
	rotation := take("replay.rotation-command", identity.FeatureText).Text
	source := take("replay.source.digest", identity.FeatureBytes).Bytes
	expires := take("replay.expires-at", identity.FeatureText).Text
	var err error
	proof.rotation, err = identity.ParseCommandID(rotation)
	if err != nil {
		valid = false
	}
	proof.expires, err = time.Parse(storedTimeLayout, expires)
	if err != nil || !sessionReadTime(proof.expires) || proof.expires.UTC().Format(storedTimeLayout) != expires {
		valid = false
	}
	if !valid || len(fields) != 0 || key == 0 || key > uint64(^uint32(0)) || len(digest) != 32 || len(source) != 32 {
		return zero, replayEvidence{}, session.ErrInvalidSessionCommand
	}
	copy(proof.lookup.Sum[:], digest)
	copy(proof.source[:], source)
	if proof.lookup.Sum == ([32]byte{}) || proof.source == ([32]byte{}) {
		return zero, replayEvidence{}, session.ErrInvalidSessionCommand
	}
	proof.lookup.KeyVersion = uint32(key)
	proof.user, proof.family = spec.Binding.UserID, spec.Binding.RecordID
	for _, id := range []string{string(spec.Binding.TenantID), spec.Binding.RecordID, string(spec.Binding.ActorID), spec.Binding.CorrelationID} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return zero, replayEvidence{}, session.ErrInvalidSessionCommand
		}
	}
	native, err := session.NewCanonicalRevokeFamilyCommand(spec.Binding, proof.version, event)
	if err != nil {
		return zero, replayEvidence{}, err
	}
	selected, _ := native.CanonicalRevokeFamily()
	return selected, proof, nil
}

func (r *Repository) validateCanonicalFamilyPlan(command identity.Command, p kernel.CommandPlan) error {
	spec, _, err := nativeCanonicalFamilyReplay(command)
	if err != nil || r == nil || r.canonicalFamilyActor == "" || spec.Binding.ActorID != r.canonicalFamilyActor ||
		p.Feature == nil || p.Feature.Contributor != r.Descriptor() || p.Feature.Operation != session.CanonicalRevokeFamilyOperation() ||
		p.SubjectType != "session_family" || p.Capability != nil || p.Lifecycle == nil || p.Lifecycle.EventType != string(identity.LifecycleSessionFamilyRevokedV1) ||
		p.Lifecycle.EventIndex != 0 || p.Lifecycle.CanonicalEventID != spec.EventID || p.Lifecycle.BeforeVersion != spec.ExpectedVersion || p.Lifecycle.AfterVersion != spec.ExpectedVersion+1 || len(p.Audits) != 1 {
		return session.ErrInvalidSessionCommand
	}
	a := p.Audits[0]
	if a.EventType != "identity.session.revoke" || a.SchemaVersion != 1 || !a.Required || a.RequiredRecordCount != 1 || a.RetentionClass != "protected" {
		return session.ErrInvalidSessionCommand
	}
	return nil
}
