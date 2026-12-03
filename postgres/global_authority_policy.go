package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const deploymentAuthorityResource authorization.ResourceType = "identity.deployment-authority"
const deploymentAuthoritySubject = "deployment_authority"

// The native composition fixes the operator and authority separately from the
// control-plane journal partition. A tenant grant never chooses these values.
type deploymentAuthorityScope struct {
	partition   identity.TenantID
	actor       identity.ActorID
	authorityID string
}

func authorizeGlobalAuthorityOperator(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, policy *CommandQueryPolicy, scope deploymentAuthorityScope, admission bool) (bool, error) {
	if ctx == nil || policy == nil || !validCommandQueryPolicy(*policy) {
		return false, coordinatorError()
	}
	if !queryScopeText(string(scope.partition)) || !queryScopeText(string(scope.actor)) || !queryScopeText(scope.authorityID) ||
		q.OperationID != identity.GlobalAuthorityAdvanceOperation || q.TenantID != scope.partition || q.RecordID != scope.authorityID ||
		q.ActorID != scope.actor || q.ActorKind != authorization.SubjectServiceAccount || q.UserID != "" || q.AnonymousFlowID != "" || q.LinkMode != 0 {
		return false, nil
	}
	r := caller.Request
	if r.Tenant != authorization.TenantID(scope.partition) || r.Subject.ID != authorization.SubjectID(scope.actor) ||
		r.Subject.Kind != authorization.SubjectServiceAccount || r.Action != authorization.Action(q.OperationID) ||
		r.Resource.Type != deploymentAuthorityResource || r.Resource.ID != authorization.ResourceID(scope.authorityID) ||
		caller.PolicyRevision != authorization.Revision(policy.PolicyVersion) {
		return false, nil
	}
	return authorizeCommandResource(ctx, q, caller, policy, admission, deploymentAuthorityResource, scope.authorityID)
}
