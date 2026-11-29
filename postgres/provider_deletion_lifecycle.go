package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

const providerDeletionPurpose = "identity.sso.provider.delete"
const providerDeletionRequestedEvent = "enterprise_provider.deletion_requested.v1"

type providerDeletionCascadeBinding struct {
	id   identity.CascadeID
	plan LifecyclePlan
}

func providerDeletionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: providerDeletionPurpose, SchemaID: "sso-provider-delete-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func providerDeletionDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.providers", Version: 1}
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
	lifecycle := w.state.lifecycle
	if lifecycle.providerDeletion != nil || lifecycle.record != nil {
		return "", w.fail(ctx, invalidLifecycle())
	}
	lifecycle.providerDeletion = &providerDeletionCascadeBinding{id: id, plan: lifecycle.plan}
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

func providerDeletionLifecycleCascade(w Work) (identity.CascadeID, error) {
	lifecycle := w.state.lifecycle
	selected := w.state.feature != nil && w.state.feature.Operation.OperationID == providerDeletionPurpose
	if !selected && lifecycle.plan.EventType != providerDeletionRequestedEvent && lifecycle.providerDeletion == nil {
		return "", nil
	}
	// LIFECYCLE_CASCADES.md's enterprise_provider_delete admission emits only
	// deletion_requested with generation one; terminal closure is a separate
	// owner transaction. A generic feature lifecycle must not bypass admission.
	if !validProviderDeletionLifecycle(w) || lifecycle.providerDeletion == nil || lifecycle.providerDeletion.plan != lifecycle.plan {
		return "", invalidLifecycle()
	}
	return lifecycle.providerDeletion.id, nil
}
