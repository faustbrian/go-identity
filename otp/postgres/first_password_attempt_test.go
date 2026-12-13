package postgres

import (
	"bytes"
	"reflect"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
)

func firstPasswordAttemptFixture(t testing.TB) (otp.CommandAttemptRecord, auth.OneTimeCode) {
	t.Helper()
	c := nativeFirstPasswordContinuationFixture(t)
	b, _ := c.Bindings()
	_, action, _ := b.Authorization.OTPFirstPasswordSession()
	op := firstPasswordConfirmationOperation()
	binding := identity.CommandBinding{CommandID: "BQUFBQUFBQUFBQUFBQUFBQ", TenantID: "tenant", UserID: "user", ActorID: action.ActorID, ActorKind: action.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, RecordID: action.TargetID, PolicyID: action.PolicyID, PolicyVersion: action.PolicyVersion, CorrelationID: "first-password-confirm"}
	issuer, err := otp.NewAttemptIssuer(2, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	code, err := auth.NewOneTimeCode("123456")
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := issuer.PrepareForCommand(t.Context(), binding, op, c, otp.AttemptModeConsume, 1, code)
	if err != nil {
		t.Fatal(err)
	}
	record, err := issuer.SealForCommand(attempt)
	if err != nil {
		t.Fatal(err)
	}
	return record, code
}

func TestFirstPasswordAttemptRecordPreservesOriginalCustody(t *testing.T) {
	record, _ := firstPasswordAttemptFixture(t)
	wire := encodeFirstPasswordAttemptRecord(record)
	got, err := decodeFirstPasswordAttemptRecord(wire, record.Binding, record.Operation)
	if err != nil {
		t.Fatal(err)
	}
	if got.Attempt.AttemptID != record.Attempt.AttemptID || got.Attempt.ExpectedVersion != record.Attempt.ExpectedVersion || got.Signature != record.Signature || !bytes.Equal(encodeFirstPasswordAttemptRecord(got), wire) {
		t.Fatal("original attempt or signature changed")
	}
	a, _ := record.Attempt.Continuation.Bindings()
	b, _ := got.Attempt.Continuation.Bindings()
	if !reflect.DeepEqual(a.Scope, b.Scope) {
		t.Fatal("original scope changed")
	}
	original, action, _ := a.Authorization.OTPFirstPasswordSession()
	restored, restoredAction, selected := b.Authorization.OTPFirstPasswordSession()
	if !selected || action != restoredAction {
		t.Fatal("original action lost")
	}
	before, _ := original.Bindings()
	after, _ := restored.Bindings()
	if !reflect.DeepEqual(before, after) {
		t.Fatal("original session changed")
	}
	for n := range wire {
		if _, err := decodeFirstPasswordAttemptRecord(wire[:n], record.Binding, record.Operation); err == nil {
			t.Fatalf("truncated record accepted at %d", n)
		}
	}
	if _, err := decodeFirstPasswordAttemptRecord(append(bytes.Clone(wire), 0), record.Binding, record.Operation); err == nil {
		t.Fatal("trailing bytes accepted")
	}
}

func TestFirstPasswordAttemptRecordRejectsOtherOperationsAndModes(t *testing.T) {
	record, _ := firstPasswordAttemptFixture(t)
	wire := encodeFirstPasswordAttemptRecord(record)
	other := record.Operation
	other.SchemaID = "password-change"
	if _, err := decodeFirstPasswordAttemptRecord(wire, record.Binding, other); err == nil {
		t.Fatal("other owner operation accepted")
	}
	record.Attempt.Mode = otp.AttemptModeCheck
	if got := encodeFirstPasswordAttemptRecord(record); len(got) != 0 {
		t.Fatal("non-consuming first-password record encoded")
	}
}
