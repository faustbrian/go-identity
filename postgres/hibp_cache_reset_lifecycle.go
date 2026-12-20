package postgres

import (
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// HIBPConfigurationResource is the exact current service-authorization resource
// for one provisioned opaque HIBP profile, never a user or provider hash prefix.
const HIBPConfigurationResource = "identity.hibp-configuration"

// HIBPCacheResetRegistration identifies only the native reset contributor. It
// does not provision a profile or authorize physical/durable cache changes.
func HIBPCacheResetRegistration() FeatureRegistration {
	return FeatureRegistration{Operation: identity.HIBPCacheResetOperation(), Contributor: ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.hibp-cache", Version: 1}}
}

// CanonicalHIBPCacheResetLifecycleContributor selects the exact canonical arm
// of the existing same-Work outbox phase. Legacy fallback must fail admission.
type CanonicalHIBPCacheResetLifecycleContributor interface {
	LifecycleContributor
	CanonicalHIBPCacheResetLifecycleSchema() identity.LifecycleEventSchemaV1
}

func canonicalHIBPCacheResetEventID(command identity.Command) identity.LifecycleEventID {
	s, ok := command.Feature()
	if !ok || s.Operation != identity.HIBPCacheResetOperation() {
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

func validCanonicalHIBPCacheResetPlan(b identity.CommandBinding, p CommandPlan) bool {
	return p.Feature != nil && *p.Feature == HIBPCacheResetRegistration() && p.SubjectType == "hibp_configuration" &&
		b.ActorKind == authorization.SubjectServiceAccount && b.UserID == "" && p.Lifecycle != nil &&
		p.Lifecycle.EventType == string(identity.LifecycleHIBPCacheResetV1) && p.Lifecycle.EventIndex == 0 &&
		p.Lifecycle.BeforeVersion > 0 && p.Lifecycle.BeforeVersion < ^uint64(0) &&
		p.Lifecycle.AfterVersion == p.Lifecycle.BeforeVersion+1 && validCanonicalLifecycleID(p.Lifecycle.CanonicalEventID, b.CommandID)
}

// Project only an actual validated native receipt and its original command.
// This does not read a cache, mutate state or create another event authority.
func canonicalHIBPCacheResetLifecycle(w Work, p LifecyclePlan, at time.Time) (identity.LifecycleEnvelopeV1, error) {
	b := w.state.binding
	if w.state.feature == nil || *w.state.feature != HIBPCacheResetRegistration() || w.state.featureReceipt == nil ||
		w.state.featureReceipt.Operation != identity.HIBPCacheResetOperation() || w.state.featureReceipt.BeforeVersion != p.BeforeVersion ||
		w.state.featureReceipt.AfterVersion != p.AfterVersion || w.state.featureCommitCommand == nil || canonicalHIBPCacheResetEventID(*w.state.featureCommitCommand) != p.CanonicalEventID {
		return identity.LifecycleEnvelopeV1{}, invalidLifecycle()
	}
	return identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: p.CanonicalEventID, Schema: identity.LifecycleHIBPCacheResetV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateHIBPConfigurationV1, AggregateID: identity.SubjectID(b.RecordID), AggregateVersion: p.AfterVersion,
		TenantID: b.TenantID, CommandID: b.CommandID, OccurredAtMicroseconds: at.UnixMicro(), PolicyVersion: b.PolicyVersion,
		Actor: identity.LifecycleActorV1{Kind: b.ActorKind, ID: identity.SubjectID(b.ActorID)}, CorrelationID: identity.CommandID(b.CorrelationID),
		CacheReset: identity.LifecycleHIBPCacheResetPayloadV1{BeforeVersion: p.BeforeVersion},
	})
}
