package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

// CanonicalSessionRevokeOneRegistration selects only the native session owner
// and the explicit original-event schema. The descriptor mirrors the published
// session.CanonicalRevokeOneOperation without reversing session's Kernel dependency.
// Registration is not source admission, session revocation or commit evidence.
func CanonicalSessionRevokeOneRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation:   identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.revoke-one", SchemaID: "session-revoke-one-canonical", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1},
	}
}

// CanonicalSessionRevokedLifecycleContributor selects the closed session arm
// through the existing same-Work outbox phase. Legacy-only adapters cannot
// satisfy this capability, and no new emitter or transaction owner is created.
type CanonicalSessionRevokedLifecycleContributor interface {
	LifecycleContributor
	CanonicalSessionRevokedLifecycleSchema() identity.LifecycleEventSchemaV1
}

func canonicalSessionRevokedIntent(command identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, bool) {
	spec, ok := command.Feature()
	if !ok || spec.Operation != CanonicalSessionRevokeOneRegistration().Operation || spec.Binding.ValidateFor(spec.Operation) != nil {
		return identity.FeatureCommandSpec{}, "", 0, false
	}
	var event identity.LifecycleEventID
	var version uint64
	var sessionID string
	for _, field := range spec.Fields {
		switch field.Name {
		case "lifecycle.event-id":
			if event != "" || field.Value.Kind != identity.FeatureText {
				return identity.FeatureCommandSpec{}, "", 0, false
			}
			event = identity.LifecycleEventID(field.Value.Text)
		case "session.version":
			if version != 0 || field.Value.Kind != identity.FeatureUint64 {
				return identity.FeatureCommandSpec{}, "", 0, false
			}
			version = field.Value.Uint64
		case "session.id":
			if sessionID != "" || field.Value.Kind != identity.FeatureText {
				return identity.FeatureCommandSpec{}, "", 0, false
			}
			sessionID = field.Value.Text
		}
	}
	valid := sessionID != "" && sessionID == spec.Binding.RecordID && version > 0 && version < ^uint64(0) && validCanonicalLifecycleID(event, spec.Binding.CommandID)
	return spec, event, version, valid
}

func validCanonicalSessionRevokedPlan(binding identity.CommandBinding, plan CommandPlan) bool {
	reg := CanonicalSessionRevokeOneRegistration()
	if plan.Feature == nil || *plan.Feature != reg || binding.ValidateFor(reg.Operation) != nil || plan.SubjectType != "session" ||
		plan.Lifecycle == nil || plan.Lifecycle.EventType != string(identity.LifecycleSessionRevokedV1) || plan.Lifecycle.EventIndex != 0 ||
		plan.Lifecycle.BeforeVersion == 0 || plan.Lifecycle.BeforeVersion == ^uint64(0) || plan.Lifecycle.AfterVersion != plan.Lifecycle.BeforeVersion+1 ||
		!validCanonicalLifecycleID(plan.Lifecycle.CanonicalEventID, binding.CommandID) || len(plan.Audits) != 1 || plan.Audits[0].EventType != "identity.session.revoke" {
		return false
	}
	if plan.Capability != nil || plan.CapabilityIssuance != nil || plan.Delivery != nil || plan.RiskEvidence != nil || plan.CommandCounters != nil ||
		plan.CaptchaEvidence != nil || plan.CaptchaReplayReservation || plan.OTP != nil || plan.CaptchaConfigurationSuccessor {
		return false
	}
	// This selected envelope cannot encode directory-string IDs. Reject them
	// before native mutation rather than fail its later structural projection.
	for _, id := range []string{string(binding.TenantID), binding.RecordID, string(binding.ActorID), binding.CorrelationID} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return false
		}
	}
	return true
}

func canonicalSessionRevokedCommandMatches(command identity.Command, plan CommandPlan) bool {
	spec, event, version, valid := canonicalSessionRevokedIntent(command)
	return valid && validCanonicalSessionRevokedPlan(spec.Binding, plan) && event == plan.Lifecycle.CanonicalEventID && version == plan.Lifecycle.BeforeVersion
}

// Project only the validated native receipt and unchanged retained command.
// The journal successor does not replace the original session payload version;
// original source lifetime and current authority remain the session owner's job.
func canonicalSessionRevokedLifecycle(w Work, plan LifecyclePlan, at time.Time) (identity.LifecycleEnvelopeV1, error) {
	binding := w.state.binding
	if w.state.feature == nil || *w.state.feature != CanonicalSessionRevokeOneRegistration() || w.state.subjectType != "session" ||
		w.state.featureReceipt == nil || w.state.featureReceipt.Operation != w.state.feature.Operation ||
		w.state.featureReceipt.BeforeVersion != plan.BeforeVersion || w.state.featureReceipt.AfterVersion != plan.AfterVersion || w.state.featureCommitCommand == nil {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	spec, event, version, valid := canonicalSessionRevokedIntent(*w.state.featureCommitCommand)
	if !valid || spec.Binding != binding || event != plan.CanonicalEventID || version != plan.BeforeVersion || plan.EventIndex != 0 || plan.EventType != string(identity.LifecycleSessionRevokedV1) {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	return identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: event, Schema: identity.LifecycleSessionRevokedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateSessionV1, AggregateID: identity.SubjectID(binding.RecordID), AggregateVersion: plan.AfterVersion,
		TenantID: binding.TenantID, CommandID: binding.CommandID, OccurredAtMicroseconds: at.UnixMicro(), PolicyVersion: binding.PolicyVersion,
		Actor: identity.LifecycleActorV1{Kind: binding.ActorKind, ID: identity.SubjectID(binding.ActorID)}, CorrelationID: identity.CommandID(binding.CorrelationID),
		SessionRevoked: identity.LifecycleSessionRevokedPayloadV1{BeforeVersion: plan.BeforeVersion},
	})
}
