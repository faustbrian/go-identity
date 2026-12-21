package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func emailOTPResetCodecSpec() identity.FeatureCommandSpec {
	s := passwordResetCodecSpec()
	s.Operation = identity.OTPPasswordResetOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	return s
}

func TestEmailOTPResetClaimBindsEveryOriginalInputAndClosesMetadataFallback(t *testing.T) {
	proof, wire := passwordResetCodecProof(t, 1)
	otherProof, _ := passwordResetCodecProof(t, 2)
	defer proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	defer otherProof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	password, _ := primitive.NewSecret([]byte("original-email-code-reset-password"))
	defer password.Destroy()
	otherPassword, _ := primitive.NewSecret([]byte("different-email-code-reset-password"))
	defer otherPassword.Destroy()
	code, _ := authproof.NewOneTimeCode("193847")
	otherCode, _ := authproof.NewOneTimeCode("193848")
	cookie := func(b byte) auth.BearerCredential {
		return auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)))
	}
	mapInput := func(secret primitive.Secret, proof capability.Proof, code authproof.OneTimeCode, bearer auth.BearerCredential) identity.Command {
		t.Helper()
		command, err := identity.NewFeatureOTPPasswordResetInputCommand(emailOTPResetCodecSpec(), secret, proof, code, bearer)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	original := mapInput(password, proof, code, cookie(1))
	claim, err := prepareClaim(original, [32]byte{1})
	if err != nil {
		t.Fatal("original email OTP reset cannot be bound", err)
	}
	same, err := prepareClaim(original, [32]byte{1})
	if err != nil || !bytes.Equal(same.canonical, claim.canonical) || !bytes.Equal(same.safeFields, claim.safeFields) {
		t.Fatal("exact original email OTP reset replay changed", err)
	}
	rotated, err := prepareClaim(original, [32]byte{2})
	if err != nil || bytes.Equal(rotated.canonical, claim.canonical) || rotated.source == nil {
		t.Fatal("retained original custody could not use the existing journal key owner", err)
	}
	retained, err := prepareClaim(*rotated.source, [32]byte{1})
	if err != nil || !bytes.Equal(retained.canonical, claim.canonical) {
		t.Fatal("key rotation renewed the original input", err)
	}
	for _, sensitive := range []string{wire, "193847", cookie(1).Token(), "original-email-code-reset-password"} {
		if bytes.Contains(claim.canonical, []byte(sensitive)) || bytes.Contains(claim.safeFields, []byte(sensitive)) {
			t.Fatal("original custody entered command journal")
		}
	}
	for _, changed := range []identity.Command{
		mapInput(otherPassword, proof, code, cookie(1)), mapInput(password, otherProof, code, cookie(1)),
		mapInput(password, proof, otherCode, cookie(1)), mapInput(password, proof, code, cookie(2)),
	} {
		got, err := prepareClaim(changed, [32]byte{1})
		if err != nil || bytes.Equal(got.canonical, claim.canonical) || !bytes.Equal(got.safeFields, claim.safeFields) {
			t.Fatal("changed original reset reused intent or changed safe scope", err)
		}
	}
	generated, err := identity.NewFeatureOTPPasswordResetCommand(emailOTPResetCodecSpec(), firstPasswordCodecHash(t, false), proof, code, cookie(1))
	if err != nil {
		t.Fatal(err)
	}
	final, err := prepareClaim(generated, [32]byte{1})
	if err != nil || bytes.Equal(final.canonical, claim.canonical) {
		t.Fatal("generated verifier lost disjoint custody", err)
	}
	plain, err := identity.NewFeatureCommand(emailOTPResetCodecSpec())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepareClaim(plain, [32]byte{1}); err == nil {
		t.Fatal("metadata omitted required reset custody")
	}
	if _, err := prepareClaim(original, [32]byte{}); err == nil {
		t.Fatal("zero journal key accepted original reset custody")
	}
	password.Destroy()
	if _, err := prepareClaim(original, [32]byte{1}); err == nil {
		t.Fatal("destroyed original password was resurrected")
	}
	if _, err := prepareClaim(generated, [32]byte{1}); err != nil {
		t.Fatal("generated verifier incorrectly borrowed destroyed input password", err)
	}
	if err := proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareClaim(generated, [32]byte{1}); err == nil {
		t.Fatal("transferred original proof was resurrected")
	}
}
