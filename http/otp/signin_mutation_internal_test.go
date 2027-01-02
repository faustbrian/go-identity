package otphttp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

var challengeNow = time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)

// challengeResult is a committed challenge-only sign-in for tenant-a whose
// continuation allows methods and whose proof payload carries pad extra
// audience bytes.
func challengeResult(t *testing.T, methods []string, pad int) (otp.SigninResult, string) {
	t.Helper()
	send, _ := identity.NewCommandID()
	command, _ := identity.NewCommandID()
	recovery, err := otp.NewSigninRecovery(otp.SigninRecoveryBindings{SendCommandID: send, Attempt: otp.AttemptRecoveryIdentity{CommandID: command, TenantID: "tenant-a", AttemptID: "AQEBAQEBAQEBAQEBAQEBAQ", Fingerprint: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI", FingerprintKeyVersion: 1}, ExpectedVersion: 1, DigestKeyVersion: 1, ScopeDigest: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	flow, _ := identity.ParsePreAuthTransactionID("bbbbbbbbbbbbbbbbbbbbbg")
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: "AAAAAAAAAAAAAAAAAAAAAQ", PrimaryProofID: auth.ProofID(command), PrimaryProofDigest: [32]byte{1}, PrimaryProofExpiresAt: challengeNow.Add(3 * time.Minute), TenantID: "tenant-a", SubjectID: "user", SourcePreAuthID: flow, Origin: "https://tenant.example", AllowedMethods: methods, PolicyVersion: 3, FactorVersion: 7, RememberPolicy: remember, Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: challengeNow, ExpiresAt: challengeNow.Add(2 * time.Minute), MaxAttempts: 3, AttemptsRemaining: 3, State: mfa.Pending, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := continuation.CapabilityPayload("https://issuer.test")
	if err != nil {
		t.Fatal(err)
	}
	for pad > 0 {
		n := min(pad, 256)
		payload.Audiences = append(payload.Audiences, strings.Repeat(string(rune('a'+len(payload.Audiences))), n))
		pad -= n
	}
	signer, err := capability.NewHMACSHA256Signer("test-key", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := capability.Issue(t.Context(), payload, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := otp.NewMFASigninResult(session.IssueResult{CommandID: command, CommitOutcome: identity.CommitOutcomeCommitted}, recovery, continuation, proof)
	if err != nil {
		t.Fatal(err)
	}
	return result, wire
}

func fixedClock(at time.Time) func() time.Time { return func() time.Time { return at } }

func TestDeliverSigninChallengeRefusesAForeignOrWideScope(t *testing.T) {
	result, _ := challengeResult(t, []string{"totp"}, 0)
	if err := deliverSigninChallenge(t.Context(), &signinAttempt{}, result, "tenant-b", fixedClock(challengeNow)); !errors.Is(err, identityhttp.ErrUnavailable) {
		t.Fatal("a challenge for another tenant was armed", err)
	}
	result, _ = challengeResult(t, []string{"security-key"}, 0)
	a := &signinAttempt{}
	if err := deliverSigninChallenge(t.Context(), a, result, "tenant-a", fixedClock(challengeNow)); !errors.Is(err, identityhttp.ErrUnavailable) || a.challenge != "" || a.out.ChallengeRequired {
		t.Fatal("a challenge allowing other methods was armed", err)
	}
}

func TestDeliverSigninChallengeAdmitsTheLongestHeaderProof(t *testing.T) {
	// Find the padding that makes the proof exactly the 4096-byte header bound.
	for pad := 2500; pad < 3300; pad++ {
		result, wire := challengeResult(t, []string{"totp"}, pad)
		if len(wire) < 4096 {
			continue
		}
		if len(wire) > 4096 {
			t.Skip("no padding yields an exact 4096-byte proof", pad, len(wire))
		}
		a := &signinAttempt{}
		if err := deliverSigninChallenge(t.Context(), a, result, "tenant-a", fixedClock(challengeNow)); err != nil || a.challenge != wire {
			t.Fatal("the longest admissible proof was refused", err)
		}
		return
	}
	t.Fatal("padding never reached 4096 bytes")
}

func TestSigninChallengeFreshnessRefusesAClockGoingBack(t *testing.T) {
	result, _ := challengeResult(t, []string{"totp"}, 0)
	now := challengeNow
	a := &signinAttempt{}
	if err := deliverSigninChallenge(context.Background(), a, result, "tenant-a", func() time.Time { return now }); err != nil || a.deliveryFresh == nil {
		t.Fatal(err)
	}
	if !a.deliveryFresh() {
		t.Fatal("a live challenge was stale")
	}
	now = challengeNow.Add(-time.Second)
	if a.deliveryFresh() {
		t.Fatal("a challenge was fresh on a clock that went back")
	}
}
