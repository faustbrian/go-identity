package postgres

import (
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// CanonicalSessionRevokeFamilyRegistration selects only the guarded native
// family owner and its original-event schema. This mirrors the published
// session descriptor without reversing session's Kernel dependency. Registration
// is not retired-lineage admission, revocation authority or commit evidence.
func CanonicalSessionRevokeFamilyRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation:   identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.revoke-family", SchemaID: "session-family-revoke-canonical", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		Contributor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1},
	}
}

// CanonicalSessionFamilyRevokedLifecycleContributor selects the exact family
// arm on the existing same-Work outbox. Single-session or scalar-only adapters
// cannot substitute; no new emitter or transaction owner is introduced.
type CanonicalSessionFamilyRevokedLifecycleContributor interface {
	LifecycleContributor
	CanonicalSessionFamilyRevokedLifecycleSchema() identity.LifecycleEventSchemaV1
}

func canonicalSessionFamilyRevokedIntent(command identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, bool) {
	spec, ok := command.Feature()
	if !ok || spec.Operation != CanonicalSessionRevokeFamilyRegistration().Operation || spec.Binding.ValidateFor(spec.Operation) != nil || spec.Binding.ActorKind != authorization.SubjectServiceAccount {
		return identity.FeatureCommandSpec{}, "", 0, false
	}
	var event identity.LifecycleEventID
	var version uint64
	for _, field := range spec.Fields {
		switch field.Name {
		case "lifecycle.event-id":
			if event != "" || field.Value.Kind != identity.FeatureText {
				return identity.FeatureCommandSpec{}, "", 0, false
			}
			event = identity.LifecycleEventID(field.Value.Text)
		case "expected.version":
			if version != 0 || field.Value.Kind != identity.FeatureUint64 {
				return identity.FeatureCommandSpec{}, "", 0, false
			}
			version = field.Value.Uint64
		}
	}
	// Retired-token provenance and original expiry stay with the native guard's
	// ValidateFeatureCommand and mandatory final source check, not this projector.
	valid := version > 0 && version < ^uint64(0) && validCanonicalLifecycleID(event, spec.Binding.CommandID)
	return spec, event, version, valid
}

func validCanonicalSessionFamilyRevokedPlan(binding identity.CommandBinding, plan CommandPlan) bool {
	reg := CanonicalSessionRevokeFamilyRegistration()
	if plan.Feature == nil || *plan.Feature != reg || binding.ValidateFor(reg.Operation) != nil || binding.ActorKind != authorization.SubjectServiceAccount ||
		plan.SubjectType != "session_family" || plan.Lifecycle == nil || plan.Lifecycle.EventType != string(identity.LifecycleSessionFamilyRevokedV1) || plan.Lifecycle.EventIndex != 0 ||
		plan.Lifecycle.BeforeVersion == 0 || plan.Lifecycle.BeforeVersion == ^uint64(0) || plan.Lifecycle.AfterVersion != plan.Lifecycle.BeforeVersion+1 ||
		!validCanonicalLifecycleID(plan.Lifecycle.CanonicalEventID, binding.CommandID) || len(plan.Audits) != 1 || plan.Audits[0].EventType != "identity.session.revoke" ||
		plan.Audits[0].RetentionClass != "protected" || !plan.Audits[0].Required || plan.Audits[0].RequiredRecordCount != 1 {
		return false
	}
	if plan.Capability != nil || plan.CapabilityIssuance != nil || plan.Delivery != nil || plan.RiskEvidence != nil || plan.CommandCounters != nil ||
		plan.CaptchaEvidence != nil || plan.CaptchaReplayReservation || plan.OTP != nil || plan.CaptchaConfigurationSuccessor {
		return false
	}
	// Reject non-encodable scope before mutation, not at the later outbox phase.
	for _, id := range []string{string(binding.TenantID), binding.RecordID, string(binding.ActorID), binding.CorrelationID} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return false
		}
	}
	return true
}

func canonicalSessionFamilyRevokedCommandMatches(command identity.Command, plan CommandPlan) bool {
	spec, event, version, valid := canonicalSessionFamilyRevokedIntent(command)
	return valid && validCanonicalSessionFamilyRevokedPlan(spec.Binding, plan) && event == plan.Lifecycle.CanonicalEventID && version == plan.Lifecycle.BeforeVersion
}

func canonicalSessionFamilyRevokedLifecycle(w Work, plan LifecyclePlan, at time.Time) (identity.LifecycleEnvelopeV1, error) {
	binding := w.state.binding
	if w.state.feature == nil || *w.state.feature != CanonicalSessionRevokeFamilyRegistration() || w.state.subjectType != "session_family" ||
		w.state.featureReceipt == nil || w.state.featureReceipt.Operation != w.state.feature.Operation ||
		w.state.featureReceipt.BeforeVersion != plan.BeforeVersion || w.state.featureReceipt.AfterVersion != plan.AfterVersion || w.state.featureCommitCommand == nil {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	spec, event, version, valid := canonicalSessionFamilyRevokedIntent(*w.state.featureCommitCommand)
	if !valid || spec.Binding != binding || event != plan.CanonicalEventID || version != plan.BeforeVersion || plan.EventIndex != 0 || plan.EventType != string(identity.LifecycleSessionFamilyRevokedV1) {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	return identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: event, Schema: identity.LifecycleSessionFamilyRevokedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateSessionFamilyV1, AggregateID: identity.SubjectID(binding.RecordID), AggregateVersion: plan.AfterVersion,
		TenantID: binding.TenantID, CommandID: binding.CommandID, OccurredAtMicroseconds: at.UnixMicro(), PolicyVersion: binding.PolicyVersion,
		Actor: identity.LifecycleActorV1{Kind: binding.ActorKind, ID: identity.SubjectID(binding.ActorID)}, CorrelationID: identity.CommandID(binding.CorrelationID),
		SessionFamilyRevoked: identity.LifecycleSessionFamilyRevokedPayloadV1{BeforeVersion: plan.BeforeVersion},
	})
}
