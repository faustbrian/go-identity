package mfapostgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func TestOTPStepUpRateSourceRequiresComposition(t *testing.T) {
	for _, service := range []*OTPActiveStepUpService{nil, {}} {
		for _, ctx := range []context.Context{nil, t.Context()} {
			lifetime, until, err := service.OTPStepUpRateSource(ctx, mfa.OtpVerifyRequest{})
			if err == nil || lifetime != 0 || !until.IsZero() {
				t.Fatal("an unselected OTP step-up supplied quota metadata")
			}
		}
	}
}

// An unselected purpose or a foreign origin is denied before any session,
// factor or risk work: no owner is installed in the fixture.
func TestOTPStepUpRateSourceDeniesUnselectedPurposeAndOrigin(t *testing.T) {
	code, err := auth.NewOneTimeCode("123456")
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.ParseCSRFToken(strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	r := mfa.OtpVerifyRequest{
		TenantID: "tenant-a", CommandID: "AAAAAAAAAAAAAAAAAAAAAw", FactorID: "AAAAAAAAAAAAAAAAAAAABA",
		Code: code, Origin: "https://app.example", Network: "192.0.2.1",
		Caller: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: "tenant-a", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user-a"}, Action: "identity.mfa.otp-verify", Resource: authorization.Resource{Type: "identity.user", ID: "user-a"}}},
		StepUp: &mfa.OTPAuthenticatedStepUp{Session: bearerauth.NewBearerCredential(strings.Repeat("A", 43)), CSRFToken: csrf, Purpose: "identity.mfa.disable", SendCommandID: "AAAAAAAAAAAAAAAAAAAABQ"},
	}
	if err := r.Validate(); err != nil {
		t.Fatal("fixture must reach native selection", err)
	}
	for name, config := range map[string]OTPActiveStepUpConfig{
		"unselected purpose": {AllowedOrigins: []string{"https://app.example"}},
		"foreign origin":     {AllowedOrigins: []string{"https://other.example"}, AllowedPurposes: []auth.Purpose{"identity.mfa.disable"}},
	} {
		s := &OTPActiveStepUpService{state: &otpActiveState{config: config}}
		lifetime, until, err := s.OTPStepUpRateSource(t.Context(), r)
		if !errors.As(err, new(identity.ForbiddenError)) || lifetime != 0 || !until.IsZero() {
			t.Fatal("an unselected OTP step-up acquired quota custody", name, err)
		}
	}
}
