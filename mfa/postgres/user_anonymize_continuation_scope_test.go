package mfapostgres

import (
	"encoding/base64"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestContinuationScopeErasureValidatesOriginalVariant(t *testing.T) {
	initial, err := continuationFixture(t).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	parent, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	parentBytes, err := base64.RawURLEncoding.Strict().DecodeString(string(parent))
	if err != nil {
		t.Fatal(err)
	}
	verification, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: initial.TenantID, UserID: identity.UserID(initial.SubjectID)}
	for _, tt := range []struct {
		origin   string
		edit     func(*mfa.ContinuationSpec)
		password bool
	}{
		{"identity.password.signin", func(s *mfa.ContinuationSpec) {
			s.PrimaryProofID, s.PrimaryProofExpiresAt = auth.ProofID(parent), s.ExpiresAt
		}, true},
		{"identity.username.signin", func(s *mfa.ContinuationSpec) {
			s.PrimaryProofID, s.PrimaryProofExpiresAt = auth.ProofID(parent), s.ExpiresAt
		}, true},
		{"identity.phone.password-signin", func(s *mfa.ContinuationSpec) {
			s.PrimaryProofID, s.PrimaryProofExpiresAt = auth.ProofID(parent), s.ExpiresAt
		}, true},
		{"identity.magic-link.consume", func(*mfa.ContinuationSpec) {}, false},
		{"identity.email.verification-signin", func(s *mfa.ContinuationSpec) { s.VerificationCommandID = verification }, false},
		{"identity.passkey.signin-verify", func(s *mfa.ContinuationSpec) {
			s.PasskeyCommandID, s.PrimaryProofID, s.AllowedMethods = parent, auth.ProofID(parent), []string{"totp"}
		}, false},
	} {
		t.Run(tt.origin, func(t *testing.T) {
			s := initial
			tt.edit(&s)
			original, err := mfa.NewPartialAuthContinuation(s)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := encodeContinuationScope(original)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
			digest, err := original.ScopeDigest()
			if err != nil {
				t.Fatal(err)
			}
			var want [32]byte
			if tt.password {
				want = continuationPrimaryHistoryDigest(s.PrimaryProofDigest, s.PolicyVersion, s.FactorVersion)
			}
			got, err := validateContinuationScopeForErasure(scope, string(s.ID), string(s.SourcePreAuthID), tt.origin,
				parentBytes, digest[:], wire, int32(s.MaxAttempts), s.IssuedAt, s.ExpiresAt)
			if err != nil || got != want {
				t.Fatal("legitimate original must preserve only its needed password history", err)
			}
			for _, variant := range []struct {
				id, source, purpose string
			}{
				{string(parent), string(s.SourcePreAuthID), tt.origin},
				{string(s.ID), string(parent), tt.origin},
				{string(s.ID), string(s.SourcePreAuthID), "identity.unselected"},
			} {
				got, err = validateContinuationScopeForErasure(scope, variant.id, variant.source, variant.purpose,
					parentBytes, digest[:], wire, int32(s.MaxAttempts), s.IssuedAt, s.ExpiresAt)
				if err == nil || got != ([32]byte{}) {
					t.Fatal("contradictory original association was accepted")
				}
			}
		})
	}
}
