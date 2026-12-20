package identity_test

import (
	"encoding/base64"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestRequiredPasswordChangeInputPreservesThreeOwnedInputs(t *testing.T) {
	// This constructor handles transport custody only, not signed purpose or
	// execution authority. The native issuer independently authenticates it.
	proof, _ := passwordResetProof(t, 0)
	secret, err := primitive.NewSecret([]byte("new password\x00raw bytes"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	cookie := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	spec := passwordResetSpec()
	spec.Operation = identity.RequiredPasswordChangeOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	input, err := identity.NewFeatureRequiredPasswordChangeInputCommand(spec, secret, proof, cookie)
	if err != nil {
		t.Fatal("dedicated three-input custody rejected", err)
	}
	if _, ok := input.RequiredPasswordChangeInputFeature(); !ok {
		t.Fatal("input scope lost")
	}
	borrowed, original, browser, ok := input.RequiredPasswordChangeInputCustody()
	if !ok || borrowed.Len() != secret.Len() || browser.Token() != cookie.Token() || original.ValidateBounds(32, 16384) != nil {
		t.Fatal("original secret/proof/browser custody changed")
	}
	for _, legacy := range []func() (identity.FeatureCommandSpec, bool){input.Feature, input.PasswordResetInputFeature, input.PasswordResetFeature, input.PasswordSigninFeature, input.PasswordChangeFeature, input.PasswordHashFeature} {
		if _, ok := legacy(); ok {
			t.Fatal("required change entered a legacy input or authority variant")
		}
	}
	generated, err := identity.NewFeatureRequiredPasswordChangeCommand(spec, "prepared-verifier", proof, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := generated.RequiredPasswordChangeFeature(); !ok {
		t.Fatal("generated verifier lost dedicated profile")
	}
	if _, ok := generated.RequiredPasswordChangeInputFeature(); ok {
		t.Fatal("generated verifier became original password custody")
	}
	if _, ok := generated.PasswordHashFeature(); ok {
		t.Fatal("change-only verifier dropped required proof/browser")
	}
	secret.Destroy()
	if borrowed.Use(func([]byte) error { t.Fatal("constructor cloned the terminal secret owner"); return nil }) == nil {
		t.Fatal("terminal password remained live")
	}
	if _, ok := input.RequiredPasswordChangeInputFeature(); !ok {
		t.Fatal("safe original metadata vanished with terminal custody")
	}
	wrong := spec
	wrong.Operation.SchemaID = "password-change"
	wrong.Binding.SchemaID = wrong.Operation.SchemaID
	if _, err := identity.NewFeatureRequiredPasswordChangeCommand(wrong, "prepared-verifier", proof, cookie); err == nil {
		t.Fatal("ordinary self-change borrowed restricted capability profile")
	}
}
