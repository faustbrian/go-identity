package identity_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func otpPasswordResetSpec() identity.FeatureCommandSpec {
	s := passwordResetSpec()
	s.Operation = identity.OTPPasswordResetOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	return s
}

func TestOTPPasswordResetCommandPreservesOriginalJointCustody(t *testing.T) {
	password, err := primitive.NewSecret([]byte(" original email-code reset\x00\xff "))
	if err != nil {
		t.Fatal(err)
	}
	defer password.Destroy()
	code, _ := authproof.NewOneTimeCode("193847")
	proof, _ := passwordResetProof(t, 0)
	cookie, hash := firstSetBearer(32), firstSetHash(t)
	spec := otpPasswordResetSpec()
	input, err := identity.NewFeatureOTPPasswordResetInputCommand(spec, password, proof, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	generated, err := identity.NewFeatureOTPPasswordResetCommand(spec, hash, proof, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields[0].Name = "changed"
	for _, command := range []identity.Command{input, generated} {
		if _, ok := command.Feature(); ok {
			t.Fatal("ordinary feature dropped reset custody")
		}
		if _, ok := command.OneTimeCode(); ok {
			t.Fatal("ordinary OTP omitted password and original browser")
		}
		if _, ok := command.PreAuthCookie(); ok {
			t.Fatal("ordinary browser path omitted password and code")
		}
		if _, ok := command.PasswordResetFeature(); ok {
			t.Fatal("code reset was relabelled as capability-link reset")
		}
		if _, ok := command.PhonePasswordResetFeature(); ok {
			t.Fatal("code reset borrowed independent SMS/TOTP custody")
		}
		for _, formatted := range []string{fmt.Sprintf("%v", command), fmt.Sprintf("%+v", command), fmt.Sprintf("%#v", command)} {
			for _, secret := range []string{"original email-code", "193847", cookie.Token(), hash.String()} {
				if strings.Contains(formatted, secret) {
					t.Fatal("diagnostic disclosed original reset custody")
				}
			}
		}
		if _, err := json.Marshal(command); err == nil {
			t.Fatal("reset custody implicitly serialized")
		}
	}
	metadata, ok := input.OTPPasswordResetInputFeature()
	if !ok || metadata.Binding != otpPasswordResetSpec().Binding {
		t.Fatal("original reset metadata lost")
	}
	for _, field := range metadata.Fields {
		if field.Name == "changed" {
			t.Fatal("original metadata aliases caller input")
		}
	}
	metadata.Fields[0].Name = "projection.changed"
	again, _ := input.OTPPasswordResetInputFeature()
	if again.Fields[0].Name == "projection.changed" {
		t.Fatal("metadata projection aliases original")
	}
	borrowed, _, gotCode, gotCookie, ok := input.OTPPasswordResetInputCustody()
	if !ok || gotCookie.Token() != cookie.Token() {
		t.Fatal("original input custody lost")
	}
	if err := borrowed.Use(func(raw []byte) error {
		if !bytes.Equal(raw, []byte(" original email-code reset\x00\xff ")) {
			t.Fatal("password bytes normalized or substituted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wantDigest, _ := code.CommandDigest([32]byte{1}, "test")
	gotDigest, err := gotCode.CommandDigest([32]byte{1}, "test")
	if err != nil || gotDigest != wantDigest {
		t.Fatal("original code changed")
	}
	gotHash, _, _, generatedCookie, ok := generated.OTPPasswordResetCustody()
	if !ok || gotHash.String() != hash.String() || generatedCookie.Token() != cookie.Token() {
		t.Fatal("generated verifier lost original browser/code custody")
	}
	if _, ok := input.OTPPasswordResetFeature(); ok {
		t.Fatal("original password entered generated verifier path")
	}
	if _, ok := generated.OTPPasswordResetInputFeature(); ok {
		t.Fatal("generated verifier entered original password path")
	}
	password.Destroy()
	if borrowed.Use(func([]byte) error { t.Fatal("borrowed password resurrected"); return nil }) == nil {
		t.Fatal("command cloned the original password owner")
	}
}

func TestOTPPasswordResetCommandRejectsMissingInputsAndForeignDescriptor(t *testing.T) {
	password, _ := primitive.NewSecret([]byte("synthetic"))
	defer password.Destroy()
	code, _ := authproof.NewOneTimeCode("193847")
	proof, _ := passwordResetProof(t, 0)
	cookie, hash := firstSetBearer(32), firstSetHash(t)
	for _, mutate := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Operation.Owner = "identity/password" },
		func(s *identity.FeatureCommandSpec) { s.Operation.OperationID = "identity.password.reset-complete" },
		func(s *identity.FeatureCommandSpec) { s.Operation.SchemaID = "password-reset-complete" },
		func(s *identity.FeatureCommandSpec) { s.Operation.SchemaVersion++ },
		func(s *identity.FeatureCommandSpec) { s.Operation.RecordRequirement = identity.FeatureRecordOmitted },
		func(s *identity.FeatureCommandSpec) {
			s.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		},
	} {
		spec := otpPasswordResetSpec()
		mutate(&spec)
		if c, err := identity.NewFeatureOTPPasswordResetInputCommand(spec, password, proof, code, cookie); err == nil || c != (identity.Command{}) {
			t.Fatal("foreign original reset descriptor admitted")
		}
		if c, err := identity.NewFeatureOTPPasswordResetCommand(spec, hash, proof, code, cookie); err == nil || c != (identity.Command{}) {
			t.Fatal("foreign generated reset descriptor admitted")
		}
	}
	for _, bad := range []struct {
		password primitive.Secret
		code     authproof.OneTimeCode
		cookie   auth.BearerCredential
	}{{primitive.Secret{}, code, cookie}, {password, authproof.OneTimeCode{}, cookie}, {password, code, auth.BearerCredential{}}, {password, code, auth.NewBearerCredential("invalid")}} {
		if c, err := identity.NewFeatureOTPPasswordResetInputCommand(otpPasswordResetSpec(), bad.password, proof, bad.code, bad.cookie); err == nil || c != (identity.Command{}) {
			t.Fatal("incomplete original reset custody admitted")
		}
	}
	if c, err := identity.NewFeatureOTPPasswordResetCommand(otpPasswordResetSpec(), primitive.EncodedHash{}, proof, code, cookie); err == nil || c != (identity.Command{}) {
		t.Fatal("zero replacement verifier admitted")
	}
}
