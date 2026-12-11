package postgres

import (
	"context"
	"encoding/base64"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const scimDeletionUnstartedBulkChildEvent = "scim.connection_deletion_bulk_child_settled.v1"
const scimDeletionUnstartedBulkChildSubject = "scim_connection_delete_unstarted_bulk_child"
const scimDeletionUnstartedBulkChildClaimSQL = `SELECT EXISTS(SELECT 1 FROM identity.identity_command_id_claims WHERE command_id=$1)`

// SCIMDeletionUnstartedBulkChildOperation identifies the separate native SCIM
// cleanup command. It is not the original child command or its authority.
func SCIMDeletionUnstartedBulkChildOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.bulk-child-settle-unstarted",
		SchemaID: "scim-connection-delete-bulk-child-settle-unstarted-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
}

// SCIMDeletionUnstartedBulkChildDescriptor identifies the native cleanup owner.
func SCIMDeletionUnstartedBulkChildDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-bulk-child-settlement", Version: 1}
}

// RequireSCIMDeletionUnstartedBulkChild checks that the original child bound
// to this exact cleanup command has no permanent claim in the current Work
// snapshot. Live and retired claims both deny; no original command data is
// returned. This is not a reservation, rollback proof for a claimed child,
// or authority to execute or settle it. The SCIM owner must fence the exact
// pending deletion and the original child's native mutation path in this
// Work, then call this guard before settlement and again at the commit fence.
func (w Work) RequireSCIMDeletionUnstartedBulkChild(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, child identity.CommandID) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, feature, transition, err := w.FeatureScope(owner)
	spec, present := command.Feature()
	op := SCIMDeletionUnstartedBulkChildOperation()
	if err != nil || !present || spec.Binding != binding || spec.Operation != op ||
		feature != (FeatureRegistration{Contributor: SCIMDeletionUnstartedBulkChildDescriptor(), Operation: op}) ||
		transition != (LifecyclePlan{EventType: scimDeletionUnstartedBulkChildEvent, AfterVersion: 1}) ||
		w.state.subjectType != scimDeletionUnstartedBulkChildSubject ||
		binding.ActorKind != authorization.SubjectUser || binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) ||
		child == binding.CommandID || !matchesSCIMDeletionBulkCommandID(spec.Fields, "scim.bulk.original-child", child) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	if _, err := identity.ParseCommandID(string(child)); err != nil {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	id, err := base64.RawURLEncoding.DecodeString(string(child))
	if err != nil {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	claimed, err := w.originalSCIMCommandClaimExists(ctx, id)
	if err != nil {
		return err
	}
	if claimed {
		return w.fail(ctx, identity.ConflictError{})
	}
	return nil
}

func (w Work) originalSCIMCommandClaimExists(ctx context.Context, id []byte) (bool, error) {
	rows, err := w.Query(ctx, scimDeletionUnstartedBulkChildClaimSQL, id)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var claimed bool
	if !rows.Next() || rows.Scan(&claimed) != nil || rows.Next() || rows.Err() != nil {
		return false, w.fail(ctx, identity.UnavailableError{})
	}
	return claimed, nil
}

func matchesSCIMDeletionBulkCommandID(fields []identity.FeatureField, name string, id identity.CommandID) bool {
	return matchesSCIMDeletionText(fields, name, string(id))
}

func matchesSCIMDeletionText(fields []identity.FeatureField, name, text string) bool {
	found := false
	for _, field := range fields {
		if field.Name == name {
			if found || field.Value.Kind != identity.FeatureText || field.Value.Text != text {
				return false
			}
			found = true
		}
	}
	return found
}
