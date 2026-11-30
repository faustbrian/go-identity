package postgres

import (
	"context"
	"encoding/base64"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const scimDeletionBulkRecoverGroupField = "scim.bulk.recover-expired-group-create"

// RecoverSCIMDeletionBulkGroupCreate reconciles only a ready Group create's
// expired original journal as part of the exact administrator settlement's
// Apply. The native owner must already hold the current administrator,
// pending deletion and acyclic child fences and pass the locked allocation.
// Both receipts and the child projection share the outer transaction; this
// method cannot commit, execute the original, or return original custody.
func (w Work) RecoverSCIMDeletionBulkGroupCreate(ctx context.Context, owner FeatureExecutionContributor, command identity.Command,
	original *Coordinator, originalOwner FeatureExecutionContributor, parentID, childID identity.CommandID, allocation string,
) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	b, feature, transition, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	op := SCIMDeletionAbortedBulkChildOperation()
	if err != nil || !ok || spec.Binding != b || spec.Operation != op || w.state.rows != nil ||
		feature != (FeatureRegistration{Contributor: SCIMDeletionAbortedBulkChildDescriptor(), Operation: op}) ||
		transition != (LifecyclePlan{EventType: scimDeletionUnstartedBulkChildEvent, AfterVersion: 1}) ||
		w.state.subjectType != scimDeletionAbortedBulkChildSubject ||
		b.ActorKind != authorization.SubjectUser || b.UserID == "" || b.ActorID != identity.ActorID(b.UserID) ||
		parentID == childID || parentID == b.CommandID || childID == b.CommandID || !queryScopeText(allocation) ||
		!matchesSCIMDeletionBulkCommandID(spec.Fields, "scim.bulk.parent", parentID) ||
		!matchesSCIMDeletionBulkCommandID(spec.Fields, "scim.bulk.original-child", childID) || !scimDeletionBulkRecoversGroup(spec.Fields) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	if _, err := identity.ParseCommandID(string(parentID)); err != nil {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	if _, err := identity.ParseCommandID(string(childID)); err != nil {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	coordinator := w.state.execution.coordinator
	if original == nil || original == coordinator || original.pool == nil || original.pool.Raw() == nil ||
		coordinator.pool.Raw() != original.pool.Raw() || original.registry == nil || original.maximumDuration <= 0 {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	group := identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.group-create", SchemaID: "identity.scim.group-create.native-v1",
		SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	entry, err := original.registry.selectFeatureOperation(FeatureRegistration{Contributor: scimUserCreationDescriptor(), Operation: group})
	_, canRecover := originalOwner.(RecoveryContributor)
	if err != nil || !canRecover || !sameParticipant(entry.contributor, originalOwner) {
		return w.fail(ctx, identity.ForbiddenError{})
	}

	bounded, cancel := context.WithTimeout(w.state.ctx, original.maximumDuration)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	id, _ := base64.RawURLEncoding.Strict().DecodeString(string(childID))
	observed, err := readRecoveryObservation(bounded, w.state.tx, id)
	if err != nil {
		return w.fail(ctx, readFailure(bounded, err))
	}
	defer func() {
		clear(observed.scope)
		clear(observed.result)
		clear(observed.plan)
		clear(observed.fingerprint)
	}()
	selectOriginal := func(o commandObservation) (identity.CommandBinding, bool) {
		binding, operation, plan, ok := scimDeletionBulkOriginal(o, b.TenantID, parentID, childID, allocation)
		return binding, ok && *operation == group && *plan.Lifecycle == (LifecyclePlan{EventType: "identity.scim.group_created.v1", AfterVersion: 1}) &&
			o.state != nil && *o.state == "pending" && o.result == nil && o.class == nil && o.resultVersion == nil && !o.until.After(o.now)
	}
	prior, ok := selectOriginal(observed)
	if !ok {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	query := identity.RecoveryQuery{CommandID: childID, TenantID: b.TenantID, UserID: prior.UserID,
		ActorID: prior.ActorID, ActorKind: prior.ActorKind, OperationID: group.OperationID, RecordID: allocation}
	result, err := original.recoverCommandInTransaction(bounded, w.state.tx, query, func(o commandObservation) error {
		if binding, ok := selectOriginal(o); !ok || binding != prior {
			return identity.ForbiddenError{}
		}
		return nil
	}, nil)
	if err != nil {
		return w.fail(ctx, err)
	}
	if result.Outcome != identity.CommitOutcomeNotCommitted || result.Binding != prior || result.Feature == nil || result.Feature.Operation != group {
		return w.fail(ctx, identity.UnavailableError{})
	}
	return w.usable()
}

func scimDeletionBulkRecoversGroup(fields []identity.FeatureField) bool {
	for _, field := range fields {
		if field.Name == scimDeletionBulkRecoverGroupField {
			return field.Value.Kind == identity.FeatureBool && field.Value.Bool
		}
	}
	return false
}
