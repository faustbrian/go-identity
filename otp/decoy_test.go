package otp_test

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/otp"
)

// A decoy challenge has a real issued shape and a fresh digest of a code
// nobody holds; invalid bounds are refused like a real issuance.
func TestDecoyChallengeIsAnIssuedChallengeWithAnUnheldCode(t *testing.T) {
	s, verifier, _ := challengeFixture(t)
	first, err := otp.NewDecoyChallenge(context.Background(), verifier, s.Continuation, s.Policy, s.IssuedAt, s.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	second, err := otp.NewDecoyChallenge(context.Background(), verifier, s.Continuation, s.Policy, s.IssuedAt, s.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := first.Bindings()
	b, _ := second.Bindings()
	if a.State != otp.ChallengeIssued || a.Version != 1 || a.UsedAttempts != 0 || a.Digest == (otp.StoredCodeDigest{}) || a.IssuedAt != s.IssuedAt || a.ExpiresAt != s.ExpiresAt {
		t.Fatal("a decoy challenge lost the real issued shape")
	}
	if a.Digest == s.Digest || b.Digest == s.Digest || a.Digest == b.Digest {
		t.Fatal("decoy codes were not drawn fresh")
	}
	if _, err := otp.NewDecoyChallenge(context.Background(), verifier, s.Continuation, s.Policy, s.IssuedAt, s.IssuedAt.Add(-time.Second)); err == nil {
		t.Fatal("a decoy accepted an expiry before issuance")
	}
	if _, err := otp.NewDecoyChallenge(context.Background(), verifier, s.Continuation, s.Policy, s.IssuedAt, s.IssuedAt.Add(time.Hour)); err == nil {
		t.Fatal("a decoy outlived its code profile")
	}
}
