package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestRequiredPasswordChangeCompletionKeepsSingleExistingProofOwner(t *testing.T) {
	c, p, _ := resetPlanFixture(t)
	s, _ := c.PasswordResetFeature()
	op := identity.RequiredPasswordChangeOperation()
	s.Binding.OperationID, s.Binding.SchemaID = op.OperationID, op.SchemaID
	p.Feature.Operation = op
	p.Audits[0].EventType = op.OperationID
	p.Capability.Purpose = "identity.password.change"
	p.Lifecycle.EventType = "password.changed.v1"
	if !validRequiredPasswordChangePlan(s.Binding, p) {
		t.Fatalf("required declaration rejected: binding=%t base=%t proof=%t", requiredPasswordChangeBinding(s.Binding), validRequiredPasswordChangeBase(p), validProtectedSingleProofPlan(s.Binding, p))
	}
	wire, err := encodeFeaturePlan(s.Binding, [32]byte{1}, p)
	if err != nil {
		t.Fatal("required password change cannot compose existing atomic one-use owner", err)
	}
	got, err := decodeFeaturePlan(s.Binding, [32]byte{1}, wire)
	if err != nil || got.Feature.Operation != op || got.Capability == nil || *got.Capability != *p.Capability || got.CapabilityIssuance != nil || got.MFAContinuation != nil {
		t.Fatal("required change completion altered proof or acquired authentication issuance", err)
	}
	wrong := p
	wrong.Capability = nil
	if _, err := encodeFeaturePlan(s.Binding, [32]byte{1}, wrong); err == nil {
		t.Fatal("required change completed without original one-use proof")
	}
}
