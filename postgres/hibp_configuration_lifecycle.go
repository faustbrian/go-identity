package postgres

import (
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// HIBPConfigurationChangeRegistration identifies only the native provider configuration contributor. It
// does not provision a profile or authorize provider access or configuration changes.
func HIBPConfigurationChangeRegistration() FeatureRegistration {
	return FeatureRegistration{Operation: identity.HIBPConfigurationChangeOperation(), Contributor: ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.hibp-configuration", Version: 1}}
}

// CanonicalHIBPConfigurationLifecycleContributor selects the exact canonical arm
// of the existing same-Work outbox phase. Legacy fallback must fail admission.
type CanonicalHIBPConfigurationLifecycleContributor interface {
	LifecycleContributor
	CanonicalHIBPConfigurationLifecycleSchema() identity.LifecycleEventSchemaV1
}

func canonicalHIBPConfigurationEventID(command identity.Command) identity.LifecycleEventID {
	s, ok := command.Feature()
	if !ok || s.Operation != identity.HIBPConfigurationChangeOperation() {
		return ""
	}
	var id identity.LifecycleEventID
	for _, field := range s.Fields {
		if field.Name == "hibp.event-id" {
			if id != "" || field.Value.Kind != identity.FeatureText {
				return ""
			}
			id = identity.LifecycleEventID(field.Value.Text)
		}
	}
	if !validCanonicalLifecycleID(id, s.Binding.CommandID) {
		return ""
	}
	return id
}

func validCanonicalHIBPConfigurationPlan(b identity.CommandBinding, p CommandPlan) bool {
	return p.Feature != nil && *p.Feature == HIBPConfigurationChangeRegistration() && p.SubjectType == "hibp_configuration" &&
		b.ActorKind == authorization.SubjectServiceAccount && b.UserID == "" && p.Lifecycle != nil &&
		p.Lifecycle.EventType == string(identity.LifecycleHIBPConfigurationChangedV1) && p.Lifecycle.EventIndex == 0 &&
		p.Lifecycle.BeforeVersion > 0 && p.Lifecycle.BeforeVersion < ^uint64(0) &&
		p.Lifecycle.AfterVersion == p.Lifecycle.BeforeVersion+1 && validCanonicalLifecycleID(p.Lifecycle.CanonicalEventID, b.CommandID)
}

// Project only an actual validated native receipt and its original command.
// This does not read a cache, mutate state or create another event authority.
func canonicalHIBPConfigurationLifecycle(w Work, p LifecyclePlan, at time.Time) (identity.LifecycleEnvelopeV1, error) {
	b := w.state.binding
	if w.state.feature == nil || *w.state.feature != HIBPConfigurationChangeRegistration() || w.state.featureReceipt == nil ||
		w.state.featureReceipt.Operation != identity.HIBPConfigurationChangeOperation() || w.state.featureReceipt.BeforeVersion != p.BeforeVersion ||
		w.state.featureReceipt.AfterVersion != p.AfterVersion || w.state.featureCommitCommand == nil || canonicalHIBPConfigurationEventID(*w.state.featureCommitCommand) != p.CanonicalEventID {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	return identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: p.CanonicalEventID, Schema: identity.LifecycleHIBPConfigurationChangedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateHIBPConfigurationV1, AggregateID: identity.SubjectID(b.RecordID), AggregateVersion: p.AfterVersion,
		TenantID: b.TenantID, CommandID: b.CommandID, OccurredAtMicroseconds: at.UnixMicro(), PolicyVersion: b.PolicyVersion,
		Actor: identity.LifecycleActorV1{Kind: b.ActorKind, ID: identity.SubjectID(b.ActorID)}, CorrelationID: identity.CommandID(b.CorrelationID),
		HIBPConfigurationChanged: identity.LifecycleHIBPConfigurationChangedPayloadV1{BeforeVersion: p.BeforeVersion},
	})
}
