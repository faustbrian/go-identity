package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

const providerDeletionPurpose = "identity.sso.provider.delete"
const providerDeletionRequestedEvent = "enterprise_provider.deletion_requested.v1"
const providerDeletionSettlementPurpose = "identity.sso.provider-deletion.settle"
const providerDeletedEvent = "enterprise_provider.deleted.v1"

type providerDeletionCascadeBinding struct {
	id         identity.CascadeID
	generation uint64
	plan       LifecyclePlan
}

func providerDeletionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: providerDeletionPurpose, SchemaID: "sso-provider-delete-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func providerDeletionDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.providers", Version: 1}
}

func providerDeletionSettlementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: providerDeletionSettlementPurpose,
		SchemaID: "sso-provider-deletion-settlement-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
}

func providerDeletionSettlementDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-settlement", Version: 1}
}

// StageProviderDeletionCascade binds one canonical nonzero cascade ID to the
// exact registered SSO provider-delete v1 Apply invocation and declared
// enterprise_provider.deletion_requested.v1 event. It returns the existing
// deterministic lifecycle event ID for this same Work's native receipt; it
// performs no SQL and does not materialize or persist the event. The native
// owner must persist its pending admission in the same transaction. The kernel
// later stages the event with cascade generation one; no cleanup or terminal
// deletion is acknowledged. Duplicate, foreign, mismatched and off-phase calls
// poison usable Work. Copies share this serial-use, invocation-only binding.
func (w Work) StageProviderDeletionCascade(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, id identity.CascadeID) (string, error) {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return "", err
	}
	if w.state.featureCommitting || !validProviderDeletionLifecycle(w) {
		return "", w.fail(ctx, invalidLifecycle())
	}
	if _, err := identity.ParseCascadeID(string(id)); err != nil {
		return "", w.fail(ctx, invalidLifecycle())
	}
	return w.bindProviderDeletionCascade(ctx, id, 1)
}

// StageProviderDeletionSettlement binds the registered native SSO settlement
// Apply and its terminal event to the cascade and generation in that exact
// command. The original native admission profile supports generation one only.
// This returns the deterministic event ID without staging the event or doing
// SQL. The SSO owner still verifies the retained acknowledgements, holds and
// current authority and commits its terminal transition in the same Work.
func (w Work) StageProviderDeletionSettlement(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, id identity.CascadeID, generation uint64) (string, error) {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return "", err
	}
	if w.state.featureCommitting || !validProviderDeletionSettlementLifecycle(w) || generation != 1 {
		return "", w.fail(ctx, invalidLifecycle())
	}
	if _, err := identity.ParseCascadeID(string(id)); err != nil {
		return "", w.fail(ctx, invalidLifecycle())
	}
	spec, ok := command.Feature()
	if !ok || !providerDeletionSettlementMatches(spec, id, generation) {
		return "", w.fail(ctx, invalidLifecycle())
	}
	return w.bindProviderDeletionCascade(ctx, id, generation)
}

func providerDeletionSettlementMatches(spec identity.FeatureCommandSpec, id identity.CascadeID, generation uint64) bool {
	var providerMatch, cascadeMatch, generationMatch bool
	for _, field := range spec.Fields {
		switch field.Name {
		case "provider.id":
			providerMatch = field.Value.Kind == identity.FeatureText && field.Value.Text == spec.Binding.RecordID
		case "provider.cascade":
			cascadeMatch = field.Value.Kind == identity.FeatureText && field.Value.Text == string(id)
		case "provider.generation":
			generationMatch = field.Value.Kind == identity.FeatureUint64 && field.Value.Uint64 == generation
		}
	}
	return providerMatch && cascadeMatch && generationMatch
}

func (w Work) bindProviderDeletionCascade(ctx context.Context, id identity.CascadeID, generation uint64) (string, error) {
	lifecycle := w.state.lifecycle
	if lifecycle.providerDeletion != nil || lifecycle.record != nil {
		return "", w.fail(ctx, invalidLifecycle())
	}
	lifecycle.providerDeletion = &providerDeletionCascadeBinding{id: id, generation: generation, plan: lifecycle.plan}
	return lifecycleEventID(w.state.binding.CommandID, lifecycle.plan.EventIndex), nil
}

func validProviderDeletionLifecycle(w Work) bool {
	feature, lifecycle := w.state.feature, w.state.lifecycle
	if feature == nil || lifecycle == nil || feature.Operation != providerDeletionOperation() || feature.Contributor != providerDeletionDescriptor() {
		return false
	}
	plan := lifecycle.plan
	return w.state.binding.ValidateFor(feature.Operation) == nil && w.state.subjectType == "sso_provider" &&
		plan.EventType == providerDeletionRequestedEvent && plan.BeforeVersion > 0 &&
		feature.Operation.ValidateRecordVersions(plan.BeforeVersion, plan.AfterVersion) == nil
}

func validProviderDeletionSettlementLifecycle(w Work) bool {
	feature, lifecycle := w.state.feature, w.state.lifecycle
	if feature == nil || lifecycle == nil || feature.Operation != providerDeletionSettlementOperation() || feature.Contributor != providerDeletionSettlementDescriptor() {
		return false
	}
	plan := lifecycle.plan
	return w.state.binding.ValidateFor(feature.Operation) == nil && w.state.subjectType == "sso_provider" &&
		plan.EventType == providerDeletedEvent && plan.BeforeVersion > 0 &&
		feature.Operation.ValidateRecordVersions(plan.BeforeVersion, plan.AfterVersion) == nil
}

func providerDeletionLifecycleCascade(w Work) (identity.CascadeID, uint64, error) {
	lifecycle := w.state.lifecycle
	var purpose string
	if w.state.feature != nil {
		purpose = w.state.feature.Operation.OperationID
	}
	switch purpose {
	case providerDeletionPurpose:
		if !validProviderDeletionLifecycle(w) {
			return "", 0, invalidLifecycle()
		}
	case providerDeletionSettlementPurpose:
		if !validProviderDeletionSettlementLifecycle(w) {
			return "", 0, invalidLifecycle()
		}
	default:
		if lifecycle.plan.EventType == providerDeletionRequestedEvent || lifecycle.plan.EventType == providerDeletedEvent || lifecycle.providerDeletion != nil {
			return "", 0, invalidLifecycle()
		}
		return "", 0, nil
	}
	bound := lifecycle.providerDeletion
	if bound == nil || bound.plan != lifecycle.plan || bound.generation != 1 {
		return "", 0, invalidLifecycle()
	}
	return bound.id, bound.generation, nil
}
