package postgres

import (
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// RiskPolicyResource is the exact current service-authorization resource for a
// provisioned tenant risk policy, distinct from users and provider configuration.
const RiskPolicyResource = "identity.risk-policy"

// RiskPolicyChangeRegistration identifies the selected native current-policy
// owner. Registration alone does not provision, select or authorize a policy.
func RiskPolicyChangeRegistration() FeatureRegistration {
	return FeatureRegistration{Operation: identity.RiskPolicyChangeOperation(), Contributor: ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.policy", Version: 1}}
}

// CanonicalRiskPolicyLifecycleContributor selects this arm of the existing
// same-Work outbox phase. A legacy JSON-only participant must fail admission.
type CanonicalRiskPolicyLifecycleContributor interface {
	LifecycleContributor
	CanonicalRiskPolicyLifecycleSchema() identity.LifecycleEventSchemaV1
}

func canonicalRiskPolicyEventID(command identity.Command) identity.LifecycleEventID {
	s, ok := command.Feature()
	if !ok || s.Operation != identity.RiskPolicyChangeOperation() {
		return ""
	}
	var id identity.LifecycleEventID
	for _, field := range s.Fields {
		if field.Name == "risk-policy.event-id" {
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

func validCanonicalRiskPolicyPlan(b identity.CommandBinding, p CommandPlan) bool {
	return p.Feature != nil && *p.Feature == RiskPolicyChangeRegistration() && p.SubjectType == "risk_policy" &&
		b.ActorKind == authorization.SubjectServiceAccount && b.UserID == "" && b.AnonymousFlowID == "" && p.Lifecycle != nil &&
		p.Lifecycle.EventType == string(identity.LifecycleRiskPolicyChangedV1) && p.Lifecycle.EventIndex == 0 &&
		p.Lifecycle.BeforeVersion > 0 && p.Lifecycle.BeforeVersion < ^uint64(0) &&
		p.Lifecycle.AfterVersion == p.Lifecycle.BeforeVersion+1 && validCanonicalLifecycleID(p.Lifecycle.CanonicalEventID, b.CommandID)
}

func canonicalRiskPolicyLifecycle(w Work, p LifecyclePlan, at time.Time) (identity.LifecycleEnvelopeV1, error) {
	b := w.state.binding
	if w.state.feature == nil || *w.state.feature != RiskPolicyChangeRegistration() || w.state.featureReceipt == nil ||
		w.state.featureReceipt.Operation != identity.RiskPolicyChangeOperation() || w.state.featureReceipt.BeforeVersion != p.BeforeVersion ||
		w.state.featureReceipt.AfterVersion != p.AfterVersion || w.state.featureCommitCommand == nil || canonicalRiskPolicyEventID(*w.state.featureCommitCommand) != p.CanonicalEventID {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	spec, ok := w.state.featureCommitCommand.Feature()
	if !ok || spec.Binding != b {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	return identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: p.CanonicalEventID, Schema: identity.LifecycleRiskPolicyChangedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateRiskPolicyV1, AggregateID: identity.SubjectID(b.RecordID), AggregateVersion: p.AfterVersion,
		TenantID: b.TenantID, CommandID: b.CommandID, OccurredAtMicroseconds: at.UnixMicro(), PolicyVersion: b.PolicyVersion,
		Actor: identity.LifecycleActorV1{Kind: b.ActorKind, ID: identity.SubjectID(b.ActorID)}, CorrelationID: identity.CommandID(b.CorrelationID),
		RiskPolicyChanged: identity.LifecycleRiskPolicyChangedPayloadV1{BeforeVersion: p.BeforeVersion},
	})
}
