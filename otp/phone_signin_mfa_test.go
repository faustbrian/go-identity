package otp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

func phoneSigninMFAFixture(t *testing.T) (session.IssueResult, otp.SigninRecovery, mfa.PartialAuthContinuation, capability.Proof, string) {
	t.Helper()
	b := signinRecoveryBindings(t)
	recovery, err := otp.NewSigninRecovery(b)
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: "AAAAAAAAAAAAAAAAAAAAAQ", PrimaryProofID: auth.ProofID(b.Attempt.CommandID), PrimaryProofDigest: [32]byte{1}, PrimaryProofExpiresAt: now.Add(3 * time.Minute), TenantID: b.Attempt.TenantID, SubjectID: "user", SourcePreAuthID: preAuthID(), Origin: "https://app.test", AllowedMethods: []string{"totp"}, PolicyVersion: 3, FactorVersion: 7, RememberPolicy: remember, Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute), MaxAttempts: 3, AttemptsRemaining: 3, State: mfa.Pending, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := continuation.CapabilityPayload("https://issuer.test")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := capability.NewHMACSHA256Signer("test-key", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := capability.Issue(context.Background(), payload, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return session.IssueResult{CommandID: b.Attempt.CommandID, CommitOutcome: identity.CommitOutcomeCommitted}, recovery, continuation, proof, wire
}

func TestPhoneSigninMFAReturnsOwnedNonFinalContinuationWithoutSession(t *testing.T) {
	issuance, recovery, continuation, proof, _ := phoneSigninMFAFixture(t)
	result, err := otp.NewMFASigninResult(issuance, recovery, continuation, proof)
	if err != nil || result.ValidateMFAContinuation() != nil {
		t.Fatal("committed phone OTP primary could not return MFA continuation", err)
	}
	next, ok := result.Continuation.(otp.MFASigninContinuation)
	if !ok {
		t.Fatal("consumer cannot distinguish non-final MFA from session")
	}
	view, retainedProof, err := next.Bindings()
	if err != nil || retainedProof != proof || result.SessionID != "" || result.Issuance.Session != (session.Session{}) || result.Issuance.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("partial authentication acquired session authority or lost proof")
	}
	want, _ := continuation.Bindings()
	got, _ := view.Bindings()
	if got.ID != want.ID || got.SourcePreAuthID != want.SourcePreAuthID || got.RememberPolicy != want.RememberPolicy || !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Fatal("continuation changed original flow, remember policy or lifetime")
	}
}

func TestPhoneSigninMFARejectsSessionAmbiguityAndMismatchedRecovery(t *testing.T) {
	issuance, recovery, continuation, proof, _ := phoneSigninMFAFixture(t)
	result, err := otp.NewMFASigninResult(issuance, recovery, continuation, proof)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := session.ParseToken(strings.Repeat("B", 42) + "A")
	csrf, _ := session.ParseCSRFToken(strings.Repeat("C", 42) + "A")
	sessionRecord, err := session.NewSession(originalSessionSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*otp.SigninResult){
		"session identity":     func(r *otp.SigninResult) { r.SessionID = "usable-session" },
		"session payload":      func(r *otp.SigninResult) { r.Issuance.Session = sessionRecord },
		"session bearer":       func(r *otp.SigninResult) { r.Issuance.Token = token },
		"synchronizer":         func(r *otp.SigninResult) { r.CSRFToken = csrf },
		"cookie metadata":      func(r *otp.SigninResult) { r.Issuance.Cookie = http.Cookie{Name: "session"} },
		"not committed":        func(r *otp.SigninResult) { r.Issuance.CommitOutcome = identity.CommitOutcomeNotCommitted },
		"unknown":              func(r *otp.SigninResult) { r.Issuance.CommitOutcome = identity.CommitOutcomeUnknown },
		"replayed proof":       func(r *otp.SigninResult) { r.Issuance.Replayed = true },
		"retry delay":          func(r *otp.SigninResult) { r.Issuance.RetryAfter = time.Second },
		"delivery lease":       func(r *otp.SigninResult) { r.Issuance.DeliveryValidUntil = time.Now() },
		"different command":    func(r *otp.SigninResult) { r.Issuance.CommandID = "AgICAgICAgICAgICAgICAg" },
		"missing recovery":     func(r *otp.SigninResult) { r.Recovery = otp.SigninRecovery{} },
		"missing continuation": func(r *otp.SigninResult) { r.Continuation = nil },
		"zero continuation":    func(r *otp.SigninResult) { r.Continuation = otp.MFASigninContinuation{} },
	} {
		t.Run(name, func(t *testing.T) {
			bad := result
			change(&bad)
			if bad.ValidateMFAContinuation() == nil {
				t.Fatal("invalid non-final outcome accepted")
			}
		})
	}
	for name, change := range map[string]func(*mfa.ContinuationSpec){
		"tenant":              func(s *mfa.ContinuationSpec) { s.TenantID = "foreign" },
		"primary command":     func(s *mfa.ContinuationSpec) { s.PrimaryProofID = "foreign-proof" },
		"verification origin": func(s *mfa.ContinuationSpec) { s.VerificationCommandID = "AgICAgICAgICAgICAgICAg" },
		"already attempted": func(s *mfa.ContinuationSpec) {
			s.State, s.Version, s.AttemptsRemaining = mfa.Challenged, 2, 2
		},
		"terminal": func(s *mfa.ContinuationSpec) {
			s.State, s.Version, s.AttemptsRemaining = mfa.Completed, 2, 2
		},
	} {
		t.Run(name, func(t *testing.T) {
			spec, _ := continuation.Bindings()
			change(&spec)
			foreign, err := mfa.NewPartialAuthContinuation(spec)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := otp.NewMFASigninResult(issuance, recovery, foreign, proof); err == nil {
				t.Fatal("foreign continuation accepted")
			}
		})
	}
	if _, err := otp.NewMFASigninResult(issuance, recovery, mfa.PartialAuthContinuation{}, proof); err == nil {
		t.Fatal("zero MFA authority accepted")
	}
}

func TestPhoneSigninMFARecoveryKeepsMetadataWithoutCredential(t *testing.T) {
	issuance, recovery, continuation, _, _ := phoneSigninMFAFixture(t)
	issuance.Replayed = true
	result, err := otp.NewMFASigninResult(issuance, recovery, continuation, capability.Proof{})
	if err != nil || result.ValidateMFAContinuation() != nil {
		t.Fatal("authorized historical MFA metadata rejected", err)
	}
	next := result.Continuation.(otp.MFASigninContinuation)
	view, proof, err := next.Bindings()
	want, _ := continuation.ScopeDigest()
	got, _ := view.ScopeDigest()
	if err != nil || want != got || proof != (capability.Proof{}) {
		t.Fatal("recovery renewed or disclosed continuation authority")
	}
	for _, legacy := range []otp.SigninResult{{}, {SessionID: "historical-session", Issuance: issuance, Recovery: recovery}} {
		if legacy.Continuation != nil || legacy.ValidateMFAContinuation() == nil {
			t.Fatal("legacy denial/session was interpreted as partial authentication")
		}
	}
}

func TestPhoneSigninMFAResultRedactsAndTransfersProofOnce(t *testing.T) {
	issuance, recovery, continuation, proof, wire := phoneSigninMFAFixture(t)
	result, err := otp.NewMFASigninResult(issuance, recovery, continuation, proof)
	if err != nil {
		t.Fatal(err)
	}
	next := result.Continuation.(otp.MFASigninContinuation)
	for _, value := range []any{result, next, struct{ private any }{next}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%q", "%x"} {
			if text := fmt.Sprintf(verb, value); strings.Contains(text, wire) || strings.Contains(text, string(issuance.CommandID)) || strings.Contains(text, "https://app.test") {
				t.Fatal("partial authentication disclosed custody")
			}
		}
	}
	if _, err := json.Marshal(next); err == nil {
		t.Fatal("continuation implicitly serialized")
	}
	if _, err := next.MarshalText(); err == nil || !strings.Contains(next.LogValue().String(), "redacted") {
		t.Fatal("text or structured diagnostics disclosed continuation")
	}
	_, first, _ := next.Bindings()
	_, alias, _ := next.Bindings()
	var revealed string
	if err := first.Transfer(context.Background(), func(_ context.Context, bytes []byte) error { revealed = string(bytes); return nil }); err != nil || revealed != wire {
		t.Fatal("first explicit transport transfer failed", err)
	}
	if err := alias.Transfer(context.Background(), func(context.Context, []byte) error { t.Fatal("proof transferred twice"); return nil }); err == nil {
		t.Fatal("copy renewed proof custody")
	}
	if err := result.ValidateMFAContinuation(); err != nil {
		t.Fatal("structural validation consumed or reauthenticated transferred proof", err)
	}
}
