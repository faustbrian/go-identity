package postgres

import (
	"context"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPhoneSignupVerifyAttemptPreservesOriginalContinuation(t *testing.T) {
	_, challenge, source, _, _ := phoneSignupIssuanceFixture(t)
	issued, _ := challenge.Bindings()
	operation := kernel.PhoneSignupVerifyRegistration().Operation
	binding := source.Binding
	binding.CommandID, _ = identity.NewCommandID()
	binding.OperationID, binding.SchemaID = operation.OperationID, operation.SchemaID
	binding.RecordID, binding.CorrelationID = string(binding.CommandID), string(binding.CommandID)
	issuer, err := otp.NewAttemptIssuer(7, [32]byte{3})
	if err != nil {
		t.Fatal(err)
	}
	code, _ := auth.NewOneTimeCode("123456")
	attempt, err := issuer.PrepareForCommand(context.Background(), binding, operation, issued.Continuation, otp.AttemptModeConsume, 1, code)
	if err != nil {
		t.Fatal(err)
	}
	original, err := issuer.SealForCommand(attempt)
	if err != nil {
		t.Fatal(err)
	}
	wire := encodeAttemptRecord(original)
	restored, err := decodeAttemptRecord(wire, binding, operation)
	if err != nil {
		t.Fatal("original signup consuming custody cannot restore", err)
	}
	if err := issuer.VerifyCommandRecord(restored); err != nil {
		t.Fatal("restored signup lost original attempt seal", err)
	}
	wanted, _ := original.Attempt.Continuation.Bindings()
	actual, _ := restored.Attempt.Continuation.Bindings()
	wantedFlow, _ := wanted.Authorization.PreAuthTransaction()
	actualFlow, _ := actual.Authorization.PreAuthTransaction()
	wantedPreauth, _ := wantedFlow.Bindings()
	actualPreauth, _ := actualFlow.Bindings()
	if actual.Scope != wanted.Scope || actual.RememberPolicy != wanted.RememberPolicy || actualPreauth != wantedPreauth {
		t.Fatal("signup consumption changed original phone, remember or pre-auth")
	}
}
