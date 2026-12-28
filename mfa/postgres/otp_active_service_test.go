package mfapostgres

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/mfa"
)

func TestOTPActivePurposeSelectionDoesNotWidenDefault(t *testing.T) {
	state := &otpActiveState{}
	if !state.allows("identity.mfa.factor-update") || state.allows("identity.mfa.disable") || state.allows("identity.mfa.recovery-regenerate") {
		t.Fatal("default action profile changed")
	}
	state.config.AllowedPurposes = []auth.Purpose{"identity.mfa.disable"}
	if !state.allows("identity.mfa.disable") || state.allows("identity.mfa.factor-update") || state.allows("identity.mfa.recovery-regenerate") {
		t.Fatal("explicit disable selection admitted another action")
	}
	state.config.AllowedPurposes = []auth.Purpose{"identity.mfa.recovery-regenerate"}
	if !state.allows("identity.mfa.recovery-regenerate") || state.allows("identity.mfa.factor-update") || state.allows("identity.mfa.disable") {
		t.Fatal("explicit regeneration selection admitted another action")
	}
}

func TestOTPActiveStepUpRequiresActualNativeOwners(t *testing.T) {
	if service, err := NewOTPActiveStepUpService(nil, OTPActiveStepUpConfig{}); err == nil || service != nil {
		t.Fatal("absent current primary, OTP or signed-evidence owners admitted")
	}
	for _, service := range []*OTPActiveStepUpService{nil, {}} {
		if out, err := service.OtpSend(t.Context(), mfa.OtpSendRequest{}); err == nil || out.CommandID != "" || out.ChallengeID != "" || out.Outcome != 0 {
			t.Fatal("unowned active service issued a code or command")
		}
		if out, err := service.OtpVerify(t.Context(), mfa.OtpVerifyRequest{}); err == nil || out.StepUpProof.Bindings().Proof.ID != "" || out.Outcome != 0 {
			t.Fatal("unowned active service issued factor evidence")
		}
	}
}

func TestPreparedOTPActiveStepUpRequiresGenerationOwner(t *testing.T) {
	enrollment := &OTPEnrollmentService{engine: &TOTPEnrollmentService{state: func() *totpEnrollmentState {
		return &totpEnrollmentState{method: "otp"}
	}}}
	config := OTPActiveStepUpConfig{
		Primary:  struct{ OTPActivePrimarySource }{},
		Issuance: struct{ OTPActiveIssuanceOwner }{},
	}
	if service, err := NewOTPActiveStepUpServiceWithPreparedGeneration(enrollment, config); err == nil || service != nil {
		t.Fatal("an issuer without code-free active preparation was accepted")
	}
}

// otpActivePurposeIssuer reports chosen step-up purposes and counts whether
// construction got past the purpose guards to the next issuer check.
type otpActivePurposeIssuer struct {
	OTPActiveIssuanceOwner
	purposes []auth.Purpose
	reached  *int
}

func (i otpActivePurposeIssuer) StepUpPurposes() ([]auth.Purpose, error) {
	return slices.Clone(i.purposes), nil
}

func (i otpActivePurposeIssuer) ValidateConfirmationKey(uint32) error {
	*i.reached++
	return errors.New("stop after the purpose guards")
}

// Construction refuses an issuer whose actions differ from the service's,
// and an allowed action an OTP proof record cannot hold, before any later
// owner check runs.
func TestOTPActiveStepUpPurposeGuards(t *testing.T) {
	enrollment := &OTPEnrollmentService{engine: &TOTPEnrollmentService{state: func() *totpEnrollmentState {
		return &totpEnrollmentState{method: "otp"}
	}}}
	signer, err := NewFactorVerificationSigningKey("active-guard", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	id, public := signer.public()
	base := OTPActiveStepUpConfig{Primary: struct{ OTPActivePrimarySource }{}, AllowedOrigins: []string{"https://identity.test"}, AttemptKeyVersion: 1, SigningKey: signer, VerificationKeys: map[string]ed25519.PublicKey{id: public}, Issuer: "issuer", Environment: "test", Audience: "identity", TTL: time.Minute}
	for _, tc := range []struct {
		name               string
		allowed, orgs, iss []auth.Purpose
		passes             bool
	}{
		{"default matches", nil, nil, []auth.Purpose{"identity.mfa.factor-update"}, true},
		{"selection and organization actions match", []auth.Purpose{"identity.mfa.disable"}, []auth.Purpose{"identity.organization.archive"}, []auth.Purpose{"identity.mfa.disable", "identity.organization.archive"}, true},
		{"issuer sends an extra action", nil, nil, []auth.Purpose{"identity.mfa.disable", "identity.mfa.factor-update"}, false},
		{"issuer lacks an organization action", nil, []auth.Purpose{"identity.organization.archive"}, []auth.Purpose{"identity.mfa.factor-update"}, false},
		{"allowed action no proof record holds", []auth.Purpose{"identity.email.change-request"}, nil, []auth.Purpose{"identity.email.change-request"}, false},
		{"organization action as an allowed purpose", []auth.Purpose{"identity.organization.archive"}, nil, []auth.Purpose{"identity.organization.archive"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reached := 0
			c := base
			c.AllowedPurposes, c.OrganizationActions = tc.allowed, tc.orgs
			c.Issuance = otpActivePurposeIssuer{purposes: tc.iss, reached: &reached}
			if service, err := NewOTPActiveStepUpService(enrollment, c); err == nil || service != nil {
				t.Fatal("the guard fixture composed a service")
			}
			if (reached == 1) != tc.passes {
				t.Fatal("purpose guard decision", tc.passes, reached)
			}
		})
	}
}

// Every OTP proof schema holds exactly its actions.
func TestOTPProofPurposeBySchema(t *testing.T) {
	for _, tc := range []struct {
		purpose auth.Purpose
		schema  uint32
	}{
		{"identity.mfa.factor-update", 2}, {"identity.mfa.disable", 2}, {"identity.organization.archive", 2},
		{"identity.organization.restore", 2}, {"identity.organization.delete", 2}, {"identity.organization.owner-transfer", 2}, {"identity.mfa.recovery-regenerate", 3},
	} {
		if otpProofSchema(tc.purpose) != tc.schema || !otpProofPurpose(tc.schema, tc.purpose) || otpProofPurpose(5-tc.schema, tc.purpose) {
			t.Fatal("proof schema for", tc.purpose)
		}
	}
	for _, purpose := range []auth.Purpose{"identity.organization.update", "identity.email.change-request", "identity.mfa.trusted-device-revoke", ""} {
		if otpProofPurpose(otpProofSchema(purpose), purpose) {
			t.Fatal("an OTP proof record holds", purpose)
		}
	}
}
