package passwordpostgres

import (
	"testing"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestEmailOTPResetMaterialUsesOnlyCanonicalPasswordWriter(t *testing.T) {
	transition := kernel.LifecyclePlan{EventType: "password.reset.v1", BeforeVersion: 1, AfterVersion: 2}
	if !replacementEffectScope(identity.OTPPasswordResetOperation(), transition) {
		t.Fatal("selected original reset cannot reach canonical password effect/recovery")
	}
	transition.EventType = "password.changed.v1"
	if replacementEffectScope(identity.OTPPasswordResetOperation(), transition) {
		t.Fatal("selected reset borrowed ordinary change lifecycle")
	}
	spec, previous, encoded, policy := replacementFixture(t)
	spec.Operation = identity.OTPPasswordResetOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID, spec.Binding.SchemaVersion = spec.Operation.OperationID, spec.Operation.SchemaID, spec.Operation.SchemaVersion
	want := kernel.CredentialResetIntent{Replacement: previous, ExpectedEnabled: true}
	fields, err := kernel.CredentialResetFields(want)
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields = append(fields, identity.FeatureField{Name: "otp.original-source", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "AgICAgICAgICAgICAgICAg"}})
	proof := resetMaterialProof(t)
	code, _ := auth.NewOneTimeCode("123456")
	hash, err := primitive.ParseEncodedHash(encoded, policy.Limits())
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureOTPPasswordResetCommand(spec, hash, proof, code, bearer.NewBearerCredential("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU"))
	if err != nil {
		t.Fatal(err)
	}
	got, material, err := passwordResetMaterial(command, policy)
	if err != nil || got != want || material.String() != encoded {
		t.Fatal("selected compound reset cannot reach existing canonical password material", err)
	}
	if _, ok := command.PasswordResetFeature(); ok {
		t.Fatal("selected compound reset became an independently usable emailed-link reset")
	}
	spec.Fields = append(spec.Fields, identity.FeatureField{Name: "reset.unknown", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
	changed, err := identity.NewFeatureOTPPasswordResetCommand(spec, hash, proof, code, bearer.NewBearerCredential("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU"))
	if err == nil {
		if _, _, err := passwordResetMaterial(changed, policy); err == nil {
			t.Fatal("unknown password/reset-owned predecessor accepted")
		}
	}
}
