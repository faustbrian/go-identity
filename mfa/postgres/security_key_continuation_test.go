package mfapostgres

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// Security-key completion charges its attempt at options and keeps one in
// reserve, so a continuation allowing security keys needs MaxAttempts >= 2.
// The guard runs before any storage, so a zero Work isolates it.
func TestPersistContinuationSecurityKeyNeedsTwoAttempts(t *testing.T) {
	continuation := func(t *testing.T, allowed []string, attempts uint32) mfa.PartialAuthContinuation {
		t.Helper()
		now := time.Now().UTC().Truncate(time.Second)
		remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		flow, err := identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		c, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: mfa.ContinuationID(id), PrimaryProofID: auth.ProofID("primary-proof"), PrimaryProofDigest: sha256.Sum256([]byte("primary")), PrimaryProofExpiresAt: now.Add(10 * time.Minute),
			TenantID: "tenant-a", SubjectID: "user-a", SourcePreAuthID: flow, Origin: "https://login.example.com", AllowedMethods: allowed, PolicyVersion: 1, FactorVersion: 3, RememberPolicy: remember,
			Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute), MaxAttempts: attempts, AttemptsRemaining: attempts, State: mfa.Pending, Version: 1})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	guard := identity.InvalidInputError{Field: "security_key_max_attempts"}
	persist := func(c mfa.PartialAuthContinuation) error {
		return persistContinuation(t.Context(), kernel.Work{}, c, identity.CommandBinding{}, [32]byte{}, 1)
	}
	var invalid identity.InvalidInputError
	if err := persist(continuation(t, []string{"security-key"}, 1)); !errors.As(err, &invalid) || invalid != guard {
		t.Fatalf("single-attempt security-key continuation was not refused: %#v", err)
	}
	for _, c := range []mfa.PartialAuthContinuation{continuation(t, []string{"security-key"}, 2), continuation(t, []string{"totp"}, 1)} {
		if err := persist(c); errors.As(err, &invalid) && invalid == guard {
			t.Fatal("attempt guard refused an allowed continuation")
		}
	}
}
