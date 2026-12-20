package risk

import "testing"

func TestCaptchaVerifierCustodyRejectsCrossedOpaqueIntentOwner(t *testing.T) {
	now := testContext().Now
	oldConfig := captchaIssuerConfig(t, &now, captchaExecutor{resolve: captchaMissing})
	nextConfig := oldConfig
	nextConfig.Hostnames = []string{"next.example.com"}
	oldCustody, err := NewCaptchaEvidenceCustody(oldConfig)
	if err != nil {
		t.Fatal(err)
	}
	nextCustody, err := NewCaptchaEvidenceCustody(nextConfig)
	if err != nil {
		t.Fatal(err)
	}
	oldIssuer, err := NewCaptchaEvidenceIssuer(oldConfig)
	if err != nil {
		t.Fatal(err)
	}
	nextIssuer, err := NewCaptchaEvidenceIssuer(nextConfig)
	if err != nil {
		t.Fatal(err)
	}
	oldIntent, err := oldIssuer.Prepare(captchaRequest(t), []byte("same-bounded-token"))
	if err != nil {
		t.Fatal(err)
	}
	nextIntent, err := nextIssuer.Prepare(captchaRequest(t), []byte("same-bounded-token"))
	if err != nil {
		t.Fatal(err)
	}
	if oldCustody.ValidateVerifierIntent(oldIntent) != nil || nextCustody.ValidateVerifierIntent(nextIntent) != nil {
		t.Fatal("independently constructed matching custody rejected")
	}
	if oldCustody.ValidateVerifierIntent(nextIntent) == nil || nextCustody.ValidateVerifierIntent(oldIntent) == nil {
		t.Fatal("equal replay labels substituted a foreign immutable verifier")
	}
	if oldCustody.ValidateVerifierIntent(CaptchaEvidenceIntent{}) == nil || (CaptchaEvidenceCustody{}).ValidateVerifierIntent(oldIntent) == nil {
		t.Fatal("zero custody admitted")
	}
}
