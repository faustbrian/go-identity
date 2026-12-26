package postgres

import (
	"context"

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

// validSCIMConnectionDeletionLifecycle admits the administrator's managed
// connection deletion and the organization deletion service actor's
// admission, each recording the connection's deletion request.
func validSCIMConnectionDeletionLifecycle(w Work) bool {
	operation := identity.FeatureOperation{Owner: "scim", OperationID: scimConnectionDeletionPurpose,
		SchemaID: scimConnectionDeletionPurpose + ".managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	descriptor := ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-connection-delete", Version: 1}
	return scimDeletionTerminalLifecycle(w, FeatureRegistration{Contributor: descriptor, Operation: operation}, scimConnectionDeletionRequestedEvent, "admit")
}

func scimConnectionDeletionVersionMatches(spec identity.FeatureCommandSpec, expected uint64) bool {
	for _, field := range spec.Fields {
		if field.Name == "expected-version" {
			return field.Value.Kind == identity.FeatureUint64 && field.Value.Uint64 == expected
		}
	}
	return false
}
