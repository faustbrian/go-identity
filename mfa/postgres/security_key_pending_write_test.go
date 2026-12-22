package mfapostgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

func TestSecurityKeyPendingWriteZeroCannotMutateOrReveal(t *testing.T) {
	for _, write := range []*SecurityKeyEnrollmentWrite{nil, {}} {
		if fields, err := write.Fields(); err == nil || fields != nil {
			t.Fatal("zero write manufactured command custody")
		}
		if err := write.Generate(t.Context(), time.Now()); err == nil {
			t.Fatal("zero write generated challenge")
		}
		if err := write.Validate(identity.Command{}, kernel.CommandPlan{}); err == nil {
			t.Fatal("zero write admitted command")
		}
		if err := write.Admit(t.Context(), kernel.Work{}, nil, identity.Command{}); err == nil {
			t.Fatal("zero write admitted preparation")
		}
		if err := write.Apply(t.Context(), kernel.Work{}, nil, identity.Command{}); err == nil {
			t.Fatal("zero write mutated storage")
		}
		if err := write.Check(t.Context(), kernel.Work{}, nil, identity.Command{}); err == nil {
			t.Fatal("zero write granted final check")
		}
		if status, err := write.Recover(t.Context(), kernel.RecoveryWork{}, nil); err == nil || status != kernel.RecoveryUnknown {
			t.Fatal("zero write certified recovery")
		}
		if record, challenge, err := write.Result(identity.CommandResult{}); err == nil || record.ID != "" {
			t.Fatal("zero write exposed protocol result", challenge)
		}
		write.Discard()
	}
	input := securityKeyEnrollmentInput(t, false, false)
	pending, err := NewPreparedSecurityKeyEnrollment(input, securityKeyEnrollmentPreparation())
	if err != nil {
		t.Fatal(err)
	}
	for _, store := range []*webauthnpg.Store{nil, {}} {
		if write, err := NewSecurityKeyEnrollmentWrite(pending, store, nil); err == nil || write != nil {
			t.Fatal("missing actual native owners created writer")
		}
	}
}
