package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const scimConnectionDeletionSettlementPurpose = "identity.scim.connection-delete.settle"

func scimConnectionDeletionSettlementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: scimConnectionDeletionSettlementPurpose,
		SchemaID: "scim-connection-deletion-settlement-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
}

func scimConnectionDeletionSettlementDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-settlement", Version: 1}
}

// StageSCIMConnectionDeletionSettlement binds the exact registered native SCIM
// settlement Apply and its declared terminal event to the original cascade and
// generation in that command. The original admission profile supports only
// generation one. This returns the deterministic event ID without materializing
// the event or performing SQL, authorization or a terminal state transition.
// The native owner must verify retained checkpoints, holds and current authority
// and commit its terminal transition in the same Work. Duplicate, foreign,
// mismatched and off-phase calls poison usable Work; copies share the binding.
func (w Work) StageSCIMConnectionDeletionSettlement(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, id identity.CascadeID, generation uint64) (string, error) {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return "", err
	}
	if w.state.featureCommitting || !validSCIMConnectionDeletionSettlementLifecycle(w) || generation != 1 {
		return "", w.fail(ctx, invalidLifecycle())
	}
	if _, err := identity.ParseCascadeID(string(id)); err != nil {
		return "", w.fail(ctx, invalidLifecycle())
	}
	spec, ok := command.Feature()
	if !ok || !scimConnectionDeletionSettlementMatches(spec, id, generation, w.state.lifecycle.plan.BeforeVersion) {
		return "", w.fail(ctx, invalidLifecycle())
	}
	return w.bindLifecycleCascade(ctx, id, generation)
}

func validSCIMConnectionDeletionSettlementLifecycle(w Work) bool {
	feature, lifecycle := w.state.feature, w.state.lifecycle
	operation := scimConnectionDeletionSettlementOperation()
	if feature == nil || lifecycle == nil || feature.Operation != operation || feature.Contributor != scimConnectionDeletionSettlementDescriptor() || w.state.subjectType != "scim_connection" {
		return false
	}
	binding, plan := w.state.binding, lifecycle.plan
	if binding.ValidateFor(operation) != nil || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) {
		return false
	}
	if _, err := identity.ParseSubjectID(binding.RecordID); err != nil {
		return false
	}
	return plan.EventType == scimConnectionDeletedEvent && plan.BeforeVersion > 0 &&
		operation.ValidateRecordVersions(plan.BeforeVersion, plan.AfterVersion) == nil
}

func scimConnectionDeletionSettlementMatches(spec identity.FeatureCommandSpec, id identity.CascadeID, generation, expectedVersion uint64) bool {
	var connectionMatch, cascadeMatch, generationMatch, versionMatch bool
	for _, field := range spec.Fields {
		switch field.Name {
		case "connection-id":
			connectionMatch = field.Value.Kind == identity.FeatureText && field.Value.Text == spec.Binding.RecordID
		case "cascade-id":
			cascadeMatch = field.Value.Kind == identity.FeatureText && field.Value.Text == string(id)
		case "generation":
			generationMatch = field.Value.Kind == identity.FeatureUint64 && field.Value.Uint64 == generation
		case "expected-version":
			versionMatch = field.Value.Kind == identity.FeatureUint64 && field.Value.Uint64 == expectedVersion
		}
	}
	return connectionMatch && cascadeMatch && generationMatch && versionMatch
}
