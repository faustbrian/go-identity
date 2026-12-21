package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestEmailOTPResetSessionEffectSelection(t *testing.T) {
	op := identity.OTPPasswordResetOperation()
	b := identity.CommandBinding{OperationID: op.OperationID}
	life := kernel.LifecyclePlan{EventType: "password.reset.v1", BeforeVersion: 7, AfterVersion: 8}
	if !resetSessionScope(b, op, life) {
		t.Fatal("exact native email OTP reset cannot select existing session effect")
	}
	op.SchemaVersion++
	if resetSessionScope(b, op, life) {
		t.Fatal("unknown selected reset schema acquired session revocation")
	}
}
