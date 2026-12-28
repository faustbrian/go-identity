package mfa_test

import (
	"fmt"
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
	s.OAuthCredential = mfa.OAuthCredentialBinding{CredentialID: "BAQEBAQEBAQEBAQEBAQEBA", CredentialVersion: 1, UserAuthorityVersion: 2, IdentifierAuthorityVersion: 3, CredentialAuthorityVersion: 4, GlobalAuthorityVersion: 5, TenantAuthorityVersion: 6}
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
	without.OAuthCommandID, without.OAuthCredential = "", mfa.OAuthCredentialBinding{}
	legacy, err := mfa.NewPartialAuthContinuation(without)
	if err != nil {
		t.Fatal(err)
	}
	legacyDigest, err := legacy.ScopeDigest()
	if err != nil || legacyDigest == digest {
		t.Fatal("OAuth origin is not part of the scope digest", err)
	}
	rebound := s
	rebound.OAuthCredential.CredentialVersion++
	if other, err := mfa.NewPartialAuthContinuation(rebound); err != nil {
		t.Fatal(err)
	} else if d, err := other.ScopeDigest(); err != nil || d == digest {
		t.Fatal("the OAuth credential binding is not part of the scope digest", err)
	}
	if got := fmt.Sprint(s.OAuthCredential); got != "mfa.OAuthCredentialBinding(redacted)" {
		t.Fatal("OAuth credential binding is not redacted", got)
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

// A continuation stored before the credential binding existed still decodes:
// its scope bytes lack the field, so its digest is unchanged, and it reports
// no valid binding, which persist and completion require.
func TestContinuationOAuthOriginWithoutBindingStillDecodes(t *testing.T) {
	s := oauthContinuationFixture(t)
	s.OAuthCredential = mfa.OAuthCredentialBinding{}
	legacy, err := mfa.NewPartialAuthContinuation(s)
	if err != nil {
		t.Fatal("a legacy OAuth continuation no longer decodes", err)
	}
	bound, err := mfa.NewPartialAuthContinuation(oauthContinuationFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	ld, lerr := legacy.ScopeDigest()
	bd, berr := bound.ScopeDigest()
	if lerr != nil || berr != nil || ld == bd {
		t.Fatal("the binding does not change the scope digest", lerr, berr)
	}
	spec, err := legacy.Bindings()
	if err != nil || spec.OAuthCredential.Valid() {
		t.Fatal("a legacy continuation claims a valid credential binding", err)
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
		"with passkey":          func(s *mfa.ContinuationSpec) { s.PasskeyCommandID = s.OAuthCommandID },
		"with verification":     func(s *mfa.ContinuationSpec) { s.VerificationCommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"no credential id":      func(s *mfa.ContinuationSpec) { s.OAuthCredential.CredentialID = "" },
		"no credential version": func(s *mfa.ContinuationSpec) { s.OAuthCredential.CredentialVersion = 0 },
		"no tenant epoch":       func(s *mfa.ContinuationSpec) { s.OAuthCredential.TenantAuthorityVersion = 0 },
		"credential without origin": func(s *mfa.ContinuationSpec) {
			s.OAuthCommandID = ""
			s.PrimaryProofID = "AgICAgICAgICAgICAgICAg"
		},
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
