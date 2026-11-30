package postgres

import (
	"context"
	"encoding/base64"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const scimDeletionAbortedBulkChildSubject = "scim_connection_delete_aborted_bulk_child"

// SCIMDeletionAbortedBulkChildOperation identifies cleanup of an original
// child's proven dependency-failure rollback, not execution of that child.
func SCIMDeletionAbortedBulkChildOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.bulk-child-settle-aborted",
		SchemaID: "scim-connection-delete-bulk-child-settle-aborted-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
}

// SCIMDeletionAbortedBulkChildDescriptor identifies the registered SCIM owner.
func SCIMDeletionAbortedBulkChildDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-bulk-aborted-child-settlement", Version: 1}
}

// RequireSCIMDeletionAbortedBulkChild proves eligibility for one exact
// original Bulk child whose retained canonical result is an untyped
// dependency-failure rollback. No original receipt, provisioning identity,
// reservation or recovery authority is returned. Pending, retired, typed
// or mismatched history cannot pass. The SCIM owner must independently
// authorize the human, hold the exact deletion and native acyclic ready-child
// fence, pass that child's allocated record ID, and check both Work phases.
// For mutations with no allocation, the exact retained binding owns the
// original target. A create must match its nonempty native allocation.
func (w Work) RequireSCIMDeletionAbortedBulkChild(ctx context.Context, owner FeatureExecutionContributor,
	command identity.Command, parentID, childID identity.CommandID, allocatedRecordID string) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, feature, transition, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	op := SCIMDeletionAbortedBulkChildOperation()
	if err != nil || !ok || spec.Binding != binding || spec.Operation != op ||
		feature != (FeatureRegistration{Contributor: SCIMDeletionAbortedBulkChildDescriptor(), Operation: op}) ||
		transition != (LifecyclePlan{EventType: scimDeletionUnstartedBulkChildEvent, AfterVersion: 1}) ||
		w.state.subjectType != scimDeletionAbortedBulkChildSubject ||
		binding.ActorKind != authorization.SubjectUser || binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) ||
		parentID == childID || parentID == binding.CommandID || childID == binding.CommandID ||
		(allocatedRecordID != "" && !queryScopeText(allocatedRecordID)) ||
		!matchesSCIMDeletionBulkCommandID(spec.Fields, "scim.bulk.parent", parentID) ||
		!matchesSCIMDeletionBulkCommandID(spec.Fields, "scim.bulk.original-child", childID) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	if _, err := identity.ParseCommandID(string(parentID)); err != nil {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	if _, err := identity.ParseCommandID(string(childID)); err != nil {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(childID))
	if err != nil {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	rows, err := w.Query(ctx, retainedCommandObservationSQL, raw)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return w.fail(ctx, identity.ForbiddenError{})
	}
	var observed commandObservation
	defer func() {
		clear(observed.scope)
		clear(observed.result)
		clear(observed.plan)
		clear(observed.fingerprint)
	}()
	if err := observed.scan(rows.Scan); err != nil {
		return w.fail(ctx, err)
	}
	if rows.Next() || rows.Err() != nil {
		return w.fail(ctx, identity.UnavailableError{})
	}
	if !eligibleSCIMDeletionAbortedBulkChild(observed, binding.TenantID, parentID, childID, allocatedRecordID) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return nil
}

func eligibleSCIMDeletionAbortedBulkChild(observed commandObservation, tenant identity.TenantID, parentID, childID identity.CommandID, allocatedRecordID string) bool {
	if observed.state == nil || *observed.state != "aborted" || observed.class == nil || *observed.class != "dependency-failure" ||
		observed.resultVersion == nil || *observed.resultVersion != 1 {
		return false
	}
	original, operation, _, ok := scimDeletionBulkOriginal(observed, tenant, parentID, childID, allocatedRecordID)
	if !ok {
		return false
	}
	result, code, err := decodeJournalResultFailure(claimRequest{safeFields: observed.scope, feature: operation}, observed.result, *observed.class)
	return err == nil && code == 0 && result.Binding == original && result.Outcome == identity.CommitOutcomeNotCommitted &&
		result.Feature != nil && result.Feature.Operation == *operation
}

func scimDeletionBulkOriginal(observed commandObservation, tenant identity.TenantID, parentID, childID identity.CommandID, allocatedRecordID string) (identity.CommandBinding, *identity.FeatureOperation, CommandPlan, bool) {
	if observed.retired || observed.tenant != string(tenant) ||
		observed.until == nil || !postgresExactTime(*observed.until) || !postgresExactTime(observed.now) ||
		len(observed.fingerprint) != 32 || observed.fingerprintKeyVersion <= 0 || len(observed.plan) == 0 {
		return identity.CommandBinding{}, nil, CommandPlan{}, false
	}
	original, operation, err := decodeObservedScope(observed.scope)
	if err != nil || operation == nil || original.CommandID != childID || original.TenantID != tenant ||
		original.ActorKind != authorization.SubjectServiceAccount || original.ActorID == "" ||
		original.OperationID != observed.purpose || original.CorrelationID != string(parentID) || !queryScopeText(original.RecordID) {
		return identity.CommandBinding{}, nil, CommandPlan{}, false
	}
	subject := featureFailureSubject(*operation)
	if subject != "scim_user" && subject != "scim_group" {
		return identity.CommandBinding{}, nil, CommandPlan{}, false
	}
	create := *operation == scimUserCreationOperation() || operation.OperationID == "identity.scim.group-create"
	if (create && allocatedRecordID == "") || (allocatedRecordID != "" && allocatedRecordID != original.RecordID) {
		return identity.CommandBinding{}, nil, CommandPlan{}, false
	}
	plan, preparationOnly, err := observedCommandPlan(original, operation, observed)
	if err != nil || preparationOnly || plan.Feature == nil || plan.Feature.Operation != *operation || plan.Feature.Contributor != scimUserCreationDescriptor() ||
		plan.SubjectType != subject || plan.SCIMBulkDenial != 0 || plan.Lifecycle == nil || len(plan.Audits) != 1 ||
		!plan.Audits[0].Required || plan.Audits[0].EventType != scimBulkApplyChildAudit || plan.Audits[0].RetentionClass != "protected" {
		return identity.CommandBinding{}, nil, CommandPlan{}, false
	}
	if _, _, err := featureAuditRecordScope(original, *operation, subject, scimBulkApplyChildAudit); err != nil {
		return identity.CommandBinding{}, nil, CommandPlan{}, false
	}
	return original, operation, plan, true
}
