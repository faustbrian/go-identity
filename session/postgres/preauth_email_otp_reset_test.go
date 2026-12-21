package postgres

import (
	"bytes"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestEmailOTPResetPreAuthNativeMappingPreservesSessionlessPurpose(t *testing.T) {
	login := testPreAuth(t, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	spec, err := login.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Binding.Intent.Purpose = session.PreAuthEmailOTPPasswordRecovery
	spec.Binding.Intent.Action = session.EmailOTPPasswordRecoveryAction
	spec.Binding.Intent.CallbackURL = ""
	spec.Binding.Intent.Remember = session.RememberPolicy{}
	spec.Binding.Intent.IdentifierBinding = [32]byte{71}
	original, err := session.NewPreAuthTransaction(spec)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := encodePreAuth(original)
	if err != nil {
		t.Fatal("email-code preauth cannot be persisted", err)
	}
	decoded, err := decodePreAuth(encoded)
	if err != nil {
		t.Fatal("email-code preauth cannot be decoded", err)
	}
	got, err := decoded.Bindings()
	if err != nil || got != spec {
		t.Fatal("stored email-code preauth lost original custody", err)
	}
	binding := preAuthIssueBinding(original)
	command, err := mapPreAuthIssue(binding, original)
	if err != nil {
		t.Fatal("email-code original issue command unavailable", err)
	}
	gotBinding, reconstructed, err := nativePreAuthIssue(command)
	if err != nil || gotBinding != binding {
		t.Fatal("native mapping changed original command custody", err)
	}
	wire, err := encodePreAuth(reconstructed)
	if err != nil || !bytes.Equal(encoded, wire) {
		t.Fatal("native mapping changed purpose, mailbox, original cookie or timeline", err)
	}
	use := PreAuthUse{Command: binding, Fingerprint: [32]byte{1}, Generation: 1}
	operation := identity.OTPPasswordResetOperation()
	use.Command.UserID, use.Command.AnonymousFlowID = "user", ""
	use.Command.OperationID, use.Command.SchemaID = operation.OperationID, operation.SchemaID
	use.Command.RecordID = "password"
	if !use.valid(spec) {
		t.Fatal("exact OTP password reset cannot consume its original browser")
	}
	use.Command.SchemaVersion++
	if use.valid(spec) {
		t.Fatal("unknown OTP reset schema consumed the selected browser")
	}
	use.Command.SchemaVersion = operation.SchemaVersion
	use.Command.OperationID, use.Command.SchemaID = "identity.otp.signin", "identity.otp.signin"
	if use.valid(spec) {
		t.Fatal("signin consumed a sessionless reset browser")
	}
}
