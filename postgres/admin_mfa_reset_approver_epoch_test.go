package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestAdminMFAResetApproverEpochRequiresDistinctCapturedActorAndExactWork(t *testing.T) {
	b, registered, life, command, original := resetApprovalWorkFixture(t)
	user, auth := original.approver.user, original.approver.authorization
	if !adminMFAResetApproverEpochScope(b, registered, life, user, auth) {
		t.Fatal("exact captured approver and reset scope rejected")
	}
	for _, changed := range []identity.UserID{b.UserID, identity.UserID(b.ActorID), "another-approver"} {
		wrong := user
		wrong.ID = changed
		if adminMFAResetApproverEpochScope(b, registered, life, wrong, auth) {
			t.Fatal("captured epoch moved to another user")
		}
	}
	inactive := user
	inactive.Status = identity.StatusDeleted
	if adminMFAResetApproverEpochScope(b, registered, life, inactive, auth) {
		t.Fatal("inactive approver accepted")
	}
	other := registered
	other.Contributor.Owner = "identity/session/postgres"
	if adminMFAResetApproverEpochScope(b, other, life, user, auth) {
		t.Fatal("foreign contributor admitted")
	}
	if err := (Work{}).RequireAdminMFAResetApproverEpoch(context.Background(), &resetApprovalWorkParticipant{}, command, user, auth); err == nil {
		t.Fatal("captured epoch admitted without an original Work")
	}
}
