package postgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

func TestGlobalAuthorityOperatorRequiresSelectedPlatformScope(t *testing.T) {
	ctx := context.Background()
	q := identity.RecoveryQuery{
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "control-plane", ActorID: "operator-a",
		ActorKind: authorization.SubjectServiceAccount, OperationID: identity.GlobalAuthorityAdvanceOperation, RecordID: "deployment-a",
	}
	scope := deploymentAuthorityScope{partition: q.TenantID, authorityID: q.RecordID, actor: q.ActorID}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Tenant: authorization.TenantID(q.TenantID), Action: identity.GlobalAuthorityAdvanceOperation,
		Subject:  authorization.Subject{Kind: q.ActorKind, ID: authorization.SubjectID(q.ActorID)},
		Resource: authorization.Resource{Type: "identity.deployment-authority", ID: authorization.ResourceID(q.RecordID)},
	}}
	var policyCalls int
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		policyCalls++
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, nil
	})}
	for _, admission := range []bool{false, true} {
		if got, err := authorizeGlobalAuthorityOperator(ctx, q, caller, &policy, scope, admission); !got || err != nil {
			t.Fatalf("platform operator was denied for admission=%v: %v", admission, err)
		}
	}
	for name, change := range map[string]func(*identity.RecoveryQuery, *authorization.DecisionContext){
		"different actor": func(query *identity.RecoveryQuery, dc *authorization.DecisionContext) {
			query.ActorID, dc.Request.Subject.ID = "operator-b", "operator-b"
		},
		"different deployment": func(query *identity.RecoveryQuery, dc *authorization.DecisionContext) {
			query.RecordID, dc.Request.Resource.ID = "deployment-b", "deployment-b"
		},
		"tenant partition": func(query *identity.RecoveryQuery, dc *authorization.DecisionContext) {
			query.TenantID, dc.Request.Tenant = "tenant-a", "tenant-a"
		},
		"user-scope policy": func(_ *identity.RecoveryQuery, dc *authorization.DecisionContext) {
			dc.Request.Resource.Type = "identity.user"
		},
		"tenant user actor": func(query *identity.RecoveryQuery, dc *authorization.DecisionContext) {
			query.ActorKind, dc.Request.Subject.Kind = authorization.SubjectUser, authorization.SubjectUser
		},
		"revision mismatch": func(_ *identity.RecoveryQuery, dc *authorization.DecisionContext) { dc.PolicyRevision++ },
	} {
		t.Run(name, func(t *testing.T) {
			candidate, dc := q, caller.Clone()
			change(&candidate, &dc)
			before := policyCalls
			if got, err := authorizeGlobalAuthorityOperator(ctx, candidate, dc, &policy, scope, true); got || err != nil || policyCalls != before {
				t.Fatal("an out-of-scope operator reached or was approved by platform policy")
			}
		})
	}
	q.UserID = "fabricated-user"
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: "fabricated-user"}
	if got, err := authorizeCommandObservation(ctx, q, caller, &policy, false); got || err != nil {
		t.Fatal("the generic tenant query path admitted a deployment command")
	}
}
