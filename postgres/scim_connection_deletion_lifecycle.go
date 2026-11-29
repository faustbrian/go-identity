package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const scimConnectionDeletionPurpose = "identity.scim.connection-delete"
const scimConnectionDeletionRequestedEvent = "scim_connection.deletion_requested.v1"
const scimConnectionDeletedEvent = "scim_connection.deleted.v1"

// StageSCIMConnectionDeletionCascade binds a canonical cascade ID to the
// original managed SCIM delete Apply and its declared request event. The
// returned deterministic event ID correlates the native pending admission with
// the outbox event in this Work. This call performs no SQL, does not authorize
// deletion, and never acknowledges cleanup. Duplicate, foreign or off-phase
// calls poison usable Work. The native owner must persist the exact admission
// and atomically disable the connection in the same Work.
func (w Work) StageSCIMConnectionDeletionCascade(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, id identity.CascadeID) (string, error) {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return "", err
	}
	if w.state.featureCommitting || !validSCIMConnectionDeletionLifecycle(w) {
		return "", w.fail(ctx, invalidLifecycle())
	}
	if _, err := identity.ParseCascadeID(string(id)); err != nil {
		return "", w.fail(ctx, invalidLifecycle())
	}
	spec, ok := command.Feature()
	if !ok || !scimConnectionDeletionVersionMatches(spec, w.state.lifecycle.plan.BeforeVersion) {
		return "", w.fail(ctx, invalidLifecycle())
	}
	return w.bindLifecycleCascade(ctx, id, 1)
}

func validSCIMConnectionDeletionLifecycle(w Work) bool {
	feature, lifecycle := w.state.feature, w.state.lifecycle
	operation := identity.FeatureOperation{Owner: "scim", OperationID: scimConnectionDeletionPurpose,
		SchemaID: scimConnectionDeletionPurpose + ".managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	descriptor := ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-connection-delete", Version: 1}
	if feature == nil || lifecycle == nil || feature.Operation != operation || feature.Contributor != descriptor || w.state.subjectType != "scim_connection" {
		return false
	}
	binding, plan := w.state.binding, lifecycle.plan
	if binding.ValidateFor(operation) != nil || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) {
		return false
	}
	if _, err := identity.ParseSubjectID(binding.RecordID); err != nil {
		return false
	}
	return plan.EventType == scimConnectionDeletionRequestedEvent && plan.BeforeVersion > 0 &&
		operation.ValidateRecordVersions(plan.BeforeVersion, plan.AfterVersion) == nil
}

func scimConnectionDeletionVersionMatches(spec identity.FeatureCommandSpec, expected uint64) bool {
	for _, field := range spec.Fields {
		if field.Name == "expected-version" {
			return field.Value.Kind == identity.FeatureUint64 && field.Value.Uint64 == expected
		}
	}
	return false
}
