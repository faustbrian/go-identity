package postgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

func TestSSODirectoryGenerationCloseOrganizationDeletionIsAnOwnedRecordOperation(t *testing.T) {
	reg := SSODirectoryGenerationCloseOrganizationDeletionRegistration()
	if err := reg.Operation.Validate(); err != nil {
		t.Fatal("the pinned root refuses the organization deletion generation close", err)
	}
	if !featureContributorOwns(reg.Contributor, reg.Operation) || recordFeatureEvent(reg) != ssoDirectoryGenerationClosedEvent ||
		recordFeatureSubject(reg) != ssoDirectorySyncGenerationSubject {
		t.Fatal("the generation close is not an owned record feature with its event and subject")
	}
}

// A lost close recovers through the query path: a service actor with no
// user on the generation record, authorized on the generation resource.
func TestSSODirectoryGenerationCloseOrganizationDeletionQueryRequiresServiceActorOnTheGeneration(t *testing.T) {
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", ActorID: "organization-deletion",
		ActorKind: authorization.SubjectServiceAccount, OperationID: SSODirectoryGenerationCloseOrganizationDeletionRegistration().Operation.OperationID,
		RecordID: "AgICAgICAgICAgICAgICAg"}
	q, caller := queryInputs(b)
	if !validQuerySubject(q) {
		t.Fatal("exact generation close query rejected")
	}
	for name, change := range map[string]func(*identity.RecoveryQuery){
		"user actor":     func(q *identity.RecoveryQuery) { q.ActorKind = authorization.SubjectUser },
		"user target":    func(q *identity.RecoveryQuery) { q.UserID = "user-a" },
		"anonymous flow": func(q *identity.RecoveryQuery) { q.AnonymousFlowID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"missing record": func(q *identity.RecoveryQuery) { q.RecordID = "" },
		"link mode":      func(q *identity.RecoveryQuery) { q.LinkMode = 1 },
	} {
		changed := q
		change(&changed)
		if validQuerySubject(changed) {
			t.Fatal(name, "accepted for the generation close")
		}
	}
	caller.Request.Resource = authorization.Resource{Type: SSODirectorySyncGenerationResource, ID: authorization.ResourceID(b.RecordID)}
	policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	for _, admission := range []bool{false, true} {
		if allowed, err := authorizeCommandObservation(context.Background(), q, caller, policy, admission); err != nil || !allowed {
			t.Fatal("exact generation observation rejected", err)
		}
		for name, resource := range map[string]authorization.Resource{
			"connection resource": {Type: SCIMConnectionResource, ID: authorization.ResourceID(b.RecordID)},
			"other generation":    {Type: SSODirectorySyncGenerationResource, ID: "BAQEBAQEBAQEBAQEBAQEBA"},
		} {
			wrong := caller.Clone()
			wrong.Request.Resource = resource
			if allowed, _ := authorizeCommandObservation(context.Background(), q, wrong, policy, admission); allowed {
				t.Fatal(name, "acquired the close observation")
			}
		}
	}
}
