package mfa

import (
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
)

func TestOTPStepUpPurposesAreClosed(t *testing.T) {
	for _, p := range []auth.Purpose{"identity.mfa.factor-update", "identity.mfa.disable", "identity.mfa.recovery-regenerate", "identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"} {
		if !otpStepUpPurpose(p) {
			t.Fatal("selectable OTP step-up purpose refused", p)
		}
	}
	for _, p := range []auth.Purpose{"", "identity.mfa.enable", "identity.email.change-request", "identity.mfa.trusted-device-revoke", "identity.organization.update"} {
		if otpStepUpPurpose(p) {
			t.Fatal("foreign OTP step-up purpose accepted", p)
		}
	}
}
