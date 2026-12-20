package risk

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestCaptchaVerifierCustodyBindsActualImmutableVerifier(t *testing.T) {
	now := testContext().Now
	c := captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing})
	old, err := NewCaptchaEvidenceCustody(c)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := old.VerifierCustody()
	if err != nil {
		t.Fatal(err)
	}
	copy, _ := old.VerifierCustody()
	if !binding.SameVerifier(copy) {
		t.Fatal("same owned verifier identity changed")
	}
	changed := c
	changed.ExpectedAction = "next_action"
	next, err := NewCaptchaEvidenceCustody(changed)
	if err != nil {
		t.Fatal(err)
	}
	nextBinding, _ := next.VerifierCustody()
	if binding.SameVerifier(nextBinding) {
		t.Fatal("changed expected action retained old verifier authority")
	}
	changed = c
	changed.Hostnames = []string{"next.example.com"}
	next, err = NewCaptchaEvidenceCustody(changed)
	if err != nil {
		t.Fatal(err)
	}
	nextBinding, _ = next.VerifierCustody()
	if binding.SameVerifier(nextBinding) {
		t.Fatal("changed hostname retained old verifier authority")
	}
	if (CaptchaEvidenceCustody{}).ValidateVerifierCustody(binding) == nil || old.ValidateVerifierCustody(nextBinding) == nil {
		t.Fatal("foreign or absent custody authenticated a verifier binding")
	}
	if err := old.ValidateVerifierCustody(binding); err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(binding); err == nil {
		t.Fatal("native verifier binding disclosed through JSON")
	}
	if strings.Contains(fmt.Sprintf("%+v", binding), c.ExpectedAction) {
		t.Fatal("native verifier binding disclosed through logging")
	}
	identities := binding.NativeIdentities()
	identities[0].Commitment[0] ^= 1
	if !binding.SameVerifier(copy) {
		t.Fatal("native projection mutated immutable custody")
	}
}
