package mfa

import (
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
)

func TestAuthenticatedStepUpAdmitsOrganizationOwnerActions(t *testing.T) {
	for _, p := range []string{"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"} {
		if !authenticatedStepUpPurpose(auth.Purpose(p)) {
			t.Fatal("organization owner action refused", p)
		}
	}
	for _, p := range []string{"identity.organization.update", "identity.organization.create", ""} {
		if authenticatedStepUpPurpose(auth.Purpose(p)) {
			t.Fatal("foreign organization action admitted", p)
		}
	}
}
