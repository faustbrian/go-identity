package postgres

import (
	"bytes"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

func TestEmailPasswordResetPreAuthCustodyRoundTripsWithoutLoginFallback(t *testing.T) {
	phone := phoneRecoveryPreAuthSeed(t)
	spec, _ := phone.Bindings()
	spec.Binding.Intent.Purpose = session.PreAuthEmailOTPPasswordRecovery
	spec.Binding.Intent.Action = session.EmailOTPPasswordRecoveryAction
	spec.Binding.Intent.CallbackURL = ""
	original, err := session.NewPreAuthTransaction(spec)
	if err != nil {
		t.Fatal(err)
	}
	wire := appendPreAuthRecord(nil, original)
	reader := recordReader{data: wire, ok: true}
	got, err := readPreAuthRecord(&reader)
	if err != nil {
		t.Fatal("original email-code browser cannot be retained by OTP", err)
	}
	projection, err := got.Bindings()
	if err != nil || projection != spec || len(reader.data) != 0 || !bytes.Equal(wire, appendPreAuthRecord(nil, got)) {
		t.Fatal("email-code preauth custody changed", err)
	}
	for size := 0; size < len(wire); size++ {
		reader := recordReader{data: wire[:size], ok: true}
		if _, err := readPreAuthRecord(&reader); err == nil {
			t.Fatalf("truncated email recovery record accepted at %d bytes", size)
		}
	}
	foreign := append([]byte(nil), wire...)
	copy(foreign, phoneRecoveryPreAuthRecordPrefix)
	reader = recordReader{data: foreign, ok: true}
	if _, err := readPreAuthRecord(&reader); err == nil {
		t.Fatal("email recovery record downgraded into phone recovery")
	}
}
