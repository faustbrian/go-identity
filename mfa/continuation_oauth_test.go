package mfa_test

import (
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

func oauthContinuationFixture(t *testing.T) mfa.ContinuationSpec {
	t.Helper()
	s := continuationFixture(t)
	s.OAuthCommandID = "AQEBAQEBAQEBAQEBAQEBAQ"
	s.PrimaryProofID = auth.ProofID(s.OAuthCommandID)
	s.AllowedMethods = []string{"otp", "recovery-code", "totp"}
	return s
}

func TestContinuationOAuthOriginCorrelatesTheSigninCommand(t *testing.T) {
	s := oauthContinuationFixture(t)
	c, err := mfa.NewPartialAuthContinuation(s)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := c.CapabilityPayload("https://issuer.test")
	if err != nil || payload.CorrelationID != string(s.OAuthCommandID) || payload.ID != string(s.ID) || payload.MaxUses != 1 {
		t.Fatal("child lost its original signin correlation", err)
	}
	digest, err := c.ScopeDigest()
	if err != nil {
		t.Fatal(err)
	}
	without := s
	without.OAuthCommandID = ""
	legacy, err := mfa.NewPartialAuthContinuation(without)
	if err != nil {
		t.Fatal(err)
	}
	legacyDigest, err := legacy.ScopeDigest()
	if err != nil || legacyDigest == digest {
		t.Fatal("OAuth origin is not part of the scope digest", err)
	}
	for _, methods := range [][]string{{"totp"}, {"otp"}, {"security-key"}, {"otp", "recovery-code", "security-key", "totp"}} {
		s := oauthContinuationFixture(t)
		s.AllowedMethods = methods
		if slicesContains(methods, "security-key") {
			s.MaxAttempts, s.AttemptsRemaining = 3, 3
		}
		if _, err := mfa.NewPartialAuthContinuation(s); err != nil {
			t.Fatal("supported factor set refused for OAuth", methods, err)
		}
	}
}

func TestContinuationOAuthOriginRefusesForeignShapes(t *testing.T) {
	for name, change := range map[string]func(*mfa.ContinuationSpec){
		"malformed":       func(s *mfa.ContinuationSpec) { s.OAuthCommandID = "malformed" },
		"another primary": func(s *mfa.ContinuationSpec) { s.PrimaryProofID = "AgICAgICAgICAgICAgICAg" },
		"continuation self": func(s *mfa.ContinuationSpec) {
			s.OAuthCommandID = identity.CommandID(s.ID)
			s.PrimaryProofID = auth.ProofID(s.ID)
		},
		"with passkey":      func(s *mfa.ContinuationSpec) { s.PasskeyCommandID = s.OAuthCommandID },
		"with verification": func(s *mfa.ContinuationSpec) { s.VerificationCommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
	} {
		t.Run(name, func(t *testing.T) {
			s := oauthContinuationFixture(t)
			change(&s)
			if _, err := mfa.NewPartialAuthContinuation(s); err == nil {
				t.Fatal("foreign OAuth origin accepted")
			}
		})
	}
}

func slicesContains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
