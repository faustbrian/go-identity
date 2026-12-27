package postgres

import (
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
)

func TestMFAActivePurposesAreClosed(t *testing.T) {
	for _, p := range []auth.Purpose{"identity.mfa.factor-update", "identity.mfa.disable", "identity.mfa.recovery-regenerate", "identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"} {
		if !mfaActivePurpose(p) {
			t.Fatal("selectable active purpose refused", p)
		}
	}
	for _, p := range []auth.Purpose{"", "identity.mfa.enable", "identity.email.change-request", "identity.organization.update", "identity.mfa.trusted-device-revoke"} {
		if mfaActivePurpose(p) {
			t.Fatal("foreign active purpose accepted", p)
		}
	}
	if _, err := NewMFAActiveIssuerForPurposes(MFAActiveIssuerConfig{}, []auth.Purpose{"identity.organization.archive", "identity.organization.archive"}); err == nil {
		t.Fatal("duplicate organization purpose accepted")
	}
}
