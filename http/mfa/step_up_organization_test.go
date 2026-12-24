package mfahttp

import (
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
)

func TestActiveStepUpAdmitsOrganizationOwnerPurposes(t *testing.T) {
	for _, p := range []auth.Purpose{"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer", "identity.email.change-request"} {
		if !activeStepUpPurpose(p) {
			t.Fatal("selectable purpose refused", p)
		}
	}
	for _, p := range []auth.Purpose{"identity.organization.update", "identity.password.verify", ""} {
		if activeStepUpPurpose(p) {
			t.Fatal("foreign purpose selectable", p)
		}
	}
}
