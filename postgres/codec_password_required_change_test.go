package postgres

import (
	"bytes"
	"encoding/base64"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestRequiredPasswordChangeClaimBindsAllOriginalInputsBeforeHash(t *testing.T) {
	s := passwordResetCodecSpec()
	s.Operation = identity.RequiredPasswordChangeOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	proof, _ := passwordResetCodecProof(t, 1)
	cookie := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	secret, err := primitive.NewSecret([]byte("synthetic-new-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	input, err := identity.NewFeatureRequiredPasswordChangeInputCommand(s, secret, proof, cookie)
	if err != nil {
		t.Fatal(err)
	}
	first, err := prepareClaim(input, [32]byte{1})
	if err != nil {
		t.Fatal("original required-change custody cannot reserve before hashing", err)
	}
	for _, kind := range []string{"password", "proof", "cookie"} {
		changedSecret, changedProof, changedCookie := secret, proof, cookie
		switch kind {
		case "password":
			changedSecret, _ = primitive.NewSecret([]byte("different-new-password"))
			t.Cleanup(changedSecret.Destroy)
		case "proof":
			changedProof, _ = passwordResetCodecProof(t, 2)
		case "cookie":
			raw := make([]byte, 32)
			raw[0] = 1
			changedCookie = auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(raw))
		}
		changed, _ := identity.NewFeatureRequiredPasswordChangeInputCommand(s, changedSecret, changedProof, changedCookie)
		other, err := prepareClaim(changed, [32]byte{1})
		if err != nil || bytes.Equal(first.canonical, other.canonical) {
			t.Fatal("changed original input reused command intent", kind, err)
		}
	}
	generated, _ := identity.NewFeatureRequiredPasswordChangeCommand(s, "synthetic-new-password", proof, cookie)
	after, err := prepareClaim(generated, [32]byte{1})
	if err != nil || bytes.Equal(first.canonical, after.canonical) {
		t.Fatal("generated verifier lost its distinct custody domain", err)
	}
	legacy, _ := identity.NewFeaturePasswordHashCommand(s, "synthetic-new-password")
	if _, err := prepareClaim(legacy, [32]byte{1}); err == nil {
		t.Fatal("hash-only legacy command omitted original capability/browser")
	}
	secret.Destroy()
	if _, err := prepareClaim(input, [32]byte{1}); err == nil {
		t.Fatal("destroyed original password acquired a fingerprint")
	}
}
