package postgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

func TestSSOSCIMDeletionOrganizationDeletionIsAnOwnedRecordOperation(t *testing.T) {
	reg := SSOSCIMDeletionOrganizationDeletionRegistration()
	if err := reg.Operation.Validate(); err != nil {
		t.Fatal("the pinned root refuses the SSO organization deletion acknowledgement", err)
	}
	if !featureContributorOwns(reg.Contributor, reg.Operation) || recordFeatureEvent(reg) != ssoSCIMDeletionAcknowledgedEvent || recordFeatureSubject(reg) != ssoSCIMDeletionSubject {
		t.Fatal("the SSO organization deletion acknowledgement is not an owned record feature with its event and subject")
	}
}

// The service actor's lost acknowledgement recovers through the query path:
// a service actor with no user on the connection record, authorized on the
// SCIM connection resource, and nothing else.
func TestSSOSCIMDeletionOrganizationDeletionQueryRequiresServiceActorOnTheConnection(t *testing.T) {
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", ActorID: "organization-deletion",
		ActorKind: authorization.SubjectServiceAccount, OperationID: SSOSCIMDeletionOrganizationDeletionRegistration().Operation.OperationID, RecordID: "connection-a"}
	q, caller := queryInputs(b)
	if !validQuerySubject(q) {
		t.Fatal("exact SSO organization deletion acknowledgement query rejected")
	}
	for name, change := range map[string]func(*identity.RecoveryQuery){
		"user actor":     func(q *identity.RecoveryQuery) { q.ActorKind = authorization.SubjectUser },
		"user target":    func(q *identity.RecoveryQuery) { q.UserID = "user-a" },
		"anonymous flow": func(q *identity.RecoveryQuery) { q.AnonymousFlowID = "AgICAgICAgICAgICAgICAg" },
		"missing record": func(q *identity.RecoveryQuery) { q.RecordID = "" },
		"link mode":      func(q *identity.RecoveryQuery) { q.LinkMode = 1 },
	} {
		changed := q
		change(&changed)
		if validQuerySubject(changed) {
			t.Fatal(name, "accepted for the SSO organization deletion acknowledgement")
		}
	}
	caller.Request.Resource = authorization.Resource{Type: SCIMConnectionResource, ID: "connection-a"}
	policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	for _, admission := range []bool{false, true} {
		if allowed, err := authorizeCommandObservation(context.Background(), q, caller, policy, admission); err != nil || !allowed {
			t.Fatal("exact connection observation rejected", err)
		}
		for name, resource := range map[string]authorization.Resource{
			"user resource":    {Type: "identity.user", ID: "connection-a"},
			"other connection": {Type: SCIMConnectionResource, ID: "connection-b"},
		} {
			wrong := caller.Clone()
			wrong.Request.Resource = resource
			if allowed, _ := authorizeCommandObservation(context.Background(), q, wrong, policy, admission); allowed {
				t.Fatal(name, "acquired the acknowledgement observation")
			}
		}
	}
}
