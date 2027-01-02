package risk

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// Every custody and evidence value refuses serialization and formats only as
// its redacted type name, whatever the verb, so no field reaches a log line,
// a JSON body or a text encoding.
func TestSensitiveValuesFormatRedactedAndRefuseSerialization(t *testing.T) {
	formatted := map[string]fmt.Formatter{
		"CaptchaReplayKeyIdentity":           CaptchaReplayKeyIdentity{},
		"CaptchaReplayKeyCustody":            CaptchaReplayKeyCustody{},
		"CaptchaProviderCredential":          CaptchaProviderCredential{},
		"CaptchaVerifierIdentity":            CaptchaVerifierIdentity{},
		"CounterKey":                         CounterKey{},
		"CounterTarget":                      CounterTarget{},
		"CounterResult":                      CounterResult{},
		"EvidenceKey":                        EvidenceKey{},
		"RiskEvidenceRef":                    RiskEvidenceRef{},
		"EvidenceIntent":                     EvidenceIntent{},
		"EvidenceIntentBinding":              EvidenceIntentBinding{},
		"PreparedEvidence":                   PreparedEvidence{},
		"EvidenceIssue":                      EvidenceIssue{},
		"EvidenceExecution":                  EvidenceExecution{},
		"PreparedProtectedProviderAdmission": PreparedProtectedProviderAdmission{},
		"EvidenceUseRequest":                 EvidenceUseRequest{},
		"VelocityAcknowledgement":            VelocityAcknowledgement{},
	}
	for name, value := range formatted {
		want := "risk." + name + "(redacted)"
		if name == "VelocityAcknowledgement" {
			// The velocity recovery values share velocityRedacted.
			want = "risk.velocityRecovery(redacted)"
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			if got := fmt.Sprintf(verb, value); got != want {
				t.Errorf("%s formatted with %s as %q, want %q", name, verb, got, want)
			}
		}
	}
	jsonValues := map[string]interface{ MarshalJSON() ([]byte, error) }{
		"CaptchaReplayKeyIdentity":           CaptchaReplayKeyIdentity{},
		"CaptchaProviderCredential":          CaptchaProviderCredential{},
		"CaptchaVerifierIdentity":            CaptchaVerifierIdentity{},
		"Subject":                            Subject{},
		"CounterDigestKey":                   CounterDigestKey{},
		"EvidenceKey":                        EvidenceKey{},
		"PhoneEvidenceRequest":               PhoneEvidenceRequest{},
		"RiskEvidenceRef":                    RiskEvidenceRef{},
		"EvidenceIntent":                     EvidenceIntent{},
		"EvidenceRecord":                     EvidenceRecord{},
		"PreparedEvidence":                   PreparedEvidence{},
		"EvidenceIssue":                      EvidenceIssue{},
		"PreparedProtectedProviderAdmission": PreparedProtectedProviderAdmission{},
		"SSODiscoveryPermit":                 SSODiscoveryPermit{},
		"EvidenceUseRequest":                 EvidenceUseRequest{},
		"VelocityAcknowledgement":            VelocityAcknowledgement{},
	}
	for name, value := range jsonValues {
		if out, err := value.MarshalJSON(); out != nil || !errors.Is(err, ErrSensitiveSerialization) {
			t.Errorf("%s JSON-encoded as %q, %v", name, out, err)
		}
	}
	textValues := map[string]interface{ MarshalText() ([]byte, error) }{
		"PreparedAuthenticationAdmission":    PreparedAuthenticationAdmission{},
		"CaptchaReplayKeyIdentity":           CaptchaReplayKeyIdentity{},
		"CaptchaReplayKeyCustody":            CaptchaReplayKeyCustody{},
		"CaptchaObservationConfig":           CaptchaObservationConfig{},
		"CaptchaAuditAttribution":            CaptchaAuditAttribution{},
		"CaptchaAuditError":                  CaptchaAuditError{},
		"CaptchaSecretVerifierProfile":       CaptchaSecretVerifierProfile{},
		"CaptchaProviderCredential":          CaptchaProviderCredential{},
		"CaptchaSecretVerifier":              CaptchaSecretVerifier{},
		"CaptchaEvidenceUseRequest":          CaptchaEvidenceUseRequest{},
		"CaptchaEvidenceUse":                 CaptchaEvidenceUse{},
		"PreparedCaptchaEvidenceUse":         PreparedCaptchaEvidenceUse{},
		"CaptchaEvidenceUseClaim":            CaptchaEvidenceUseClaim{},
		"CaptchaVerifierCustody":             CaptchaVerifierCustody{},
		"CaptchaVerifierIdentity":            CaptchaVerifierIdentity{},
		"PhoneRecoveryScope":                 PhoneRecoveryScope{},
		"CarrierRequest":                     CarrierRequest{},
		"CarrierObservation":                 CarrierObservation{},
		"CarrierAssessment":                  CarrierAssessment{},
		"Subject":                            Subject{},
		"CounterDigestKey":                   CounterDigestKey{},
		"EvidenceKey":                        EvidenceKey{},
		"PhoneEvidenceRequest":               PhoneEvidenceRequest{},
		"RiskEvidenceRef":                    RiskEvidenceRef{},
		"EvidenceIntent":                     EvidenceIntent{},
		"EvidenceRecord":                     EvidenceRecord{},
		"PreparedEvidence":                   PreparedEvidence{},
		"EvidenceIssue":                      EvidenceIssue{},
		"PasskeySigninCaptchaBridge":         PasskeySigninCaptchaBridge{},
		"PreparedPasskeySigninCaptchaBridge": PreparedPasskeySigninCaptchaBridge{},
		"PreparedProtectedProviderAdmission": PreparedProtectedProviderAdmission{},
		"SSODiscoveryPermit":                 SSODiscoveryPermit{},
		"EvidenceUseRequest":                 EvidenceUseRequest{},
		"EvidenceUse":                        EvidenceUse{},
		"VelocityGlobalObservation":          VelocityGlobalObservation{},
		"VelocityGlobalObservationHandle":    VelocityGlobalObservationHandle{},
		"VelocityAcknowledgement":            VelocityAcknowledgement{},
	}
	for name, value := range textValues {
		if out, err := value.MarshalText(); out != nil || !errors.Is(err, ErrSensitiveSerialization) {
			t.Errorf("%s text-encoded as %q, %v", name, out, err)
		}
	}
	// Redaction does not depend on emptiness, and the standard encoder takes
	// the same refusal path.
	key, err := NewEvidenceKey(1, []byte("0123456789abcdef0123456789abcdef"), []byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%+v", key); got != "risk.EvidenceKey(redacted)" {
		t.Fatal("a populated key formatted its fields", got)
	}
	if out, err := json.Marshal(struct{ Key EvidenceKey }{key}); out != nil || !errors.Is(err, ErrSensitiveSerialization) {
		t.Fatal("the standard encoder serialized a populated key", err)
	}
}
