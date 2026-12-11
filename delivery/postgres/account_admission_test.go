package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestNewDeliveryCustodyUsesItsOriginalSubject(t *testing.T) {
	_, base, _ := custodyFixture(t)
	user := base.Command
	anonymous := user
	anonymous.UserID, anonymous.AnonymousFlowID = "", "anonymous-flow"
	for _, tc := range []struct {
		name        string
		binding     identity.CommandBinding
		subject     string
		noOp        bool
		requiresRow bool
	}{
		{name: "real account", binding: user, subject: string(user.UserID), requiresRow: true},
		{name: "anonymous registration", binding: anonymous, subject: anonymous.AnonymousFlowID},
		{name: "no-op has no sendable custody", binding: user, subject: string(user.UserID), noOp: true},
		{name: "legacy effect subject still belongs to original account", binding: user, subject: "alternate-reference", requiresRow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent := base
			intent.Command, intent.Intent.SubjectID, intent.NoOpEquivalent = tc.binding, tc.subject, tc.noOp
			if required := requiresUserDeliveryAccount(tc.binding, []preparedIntent{{binding: intent}}); required != tc.requiresRow {
				t.Fatalf("account check selected=%v, want %v", required, tc.requiresRow)
			}
		})
	}
}

func TestNewDeliveryCustodyRespectsAccountPrivacyLifecycle(t *testing.T) {
	for _, tc := range []struct {
		status      identity.Status
		disposition string
		want        bool
	}{
		{identity.StatusActive, "idle", true},
		{identity.StatusSuspended, "idle", true},
		{identity.StatusBanned, "idle", true},
		{identity.StatusSuspended, "anonymization-pending", false},
		{identity.StatusBanned, "deletion-pending", false},
		{identity.StatusAnonymized, "idle", false},
		{identity.StatusDeleted, "idle", false},
		{identity.StatusActive, "unknown", false},
	} {
		t.Run(string(tc.status)+"/"+tc.disposition, func(t *testing.T) {
			if got := allowsNewUserDelivery(tc.status, tc.disposition); got != tc.want {
				t.Fatalf("new custody allowed=%v, want %v", got, tc.want)
			}
		})
	}
}
