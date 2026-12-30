package otp_test

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

func TestMFAContinuationBindingsReturnsOnlyValidatedCustody(t *testing.T) {
	issuance, recovery, continuation, proof, _ := phoneSigninMFAFixture(t)
	result, err := otp.NewMFASigninResult(issuance, recovery, continuation, proof)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := continuation.Bindings()
	scope, got, err := result.MFAContinuationBindings()
	if err != nil || !reflect.DeepEqual(scope, want) || got != proof {
		t.Fatal("validated continuation bindings changed scope or proof", err)
	}
	issuance.Replayed = true
	replay, err := otp.NewMFASigninResult(issuance, recovery, continuation, capability.Proof{})
	if err != nil {
		t.Fatal(err)
	}
	scope, got, err = replay.MFAContinuationBindings()
	if err != nil || !reflect.DeepEqual(scope, want) || got != (capability.Proof{}) {
		t.Fatal("replayed continuation bindings disclosed proof or lost scope", err)
	}
	token, _ := session.ParseToken(strings.Repeat("B", 42) + "A")
	csrf, _ := session.ParseCSRFToken(strings.Repeat("C", 42) + "A")
	record, err := session.NewSession(originalSessionSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name   string
		change func(*otp.SigninResult)
	}{
		{"missing recovery", func(r *otp.SigninResult) { r.Recovery = otp.SigninRecovery{} }},
		{"different command", func(r *otp.SigninResult) { r.Issuance.CommandID = "AgICAgICAgICAgICAgICAg" }},
		{"not committed", func(r *otp.SigninResult) { r.Issuance.CommitOutcome = identity.CommitOutcomeNotCommitted }},
		{"retry delay", func(r *otp.SigninResult) { r.Issuance.RetryAfter = time.Second }},
		{"delivery lease", func(r *otp.SigninResult) { r.Issuance.DeliveryValidUntil = time.Now() }},
		{"session identity", func(r *otp.SigninResult) { r.SessionID = "usable-session" }},
		{"session payload", func(r *otp.SigninResult) { r.Issuance.Session = record }},
		{"session bearer", func(r *otp.SigninResult) { r.Issuance.Token = token }},
		{"synchronizer", func(r *otp.SigninResult) { r.CSRFToken = csrf }},
		{"cookie metadata", func(r *otp.SigninResult) { r.Issuance.Cookie = http.Cookie{Name: "session"} }},
		{"missing continuation", func(r *otp.SigninResult) { r.Continuation = nil }},
		{"zero continuation", func(r *otp.SigninResult) { r.Continuation = otp.MFASigninContinuation{} }},
		{"replayed proof", func(r *otp.SigninResult) { r.Issuance.Replayed = true }},
	}
	for _, row := range rows {
		bad := result
		row.change(&bad)
		scope, got, err := bad.MFAContinuationBindings()
		if !errors.Is(err, otp.ErrInvalidAttempt) || !reflect.DeepEqual(scope, mfa.ContinuationSpec{}) || got != (capability.Proof{}) {
			t.Fatal("refused continuation returned bindings", row.name, err)
		}
		if err := bad.ValidateMFAContinuation(); !errors.Is(err, otp.ErrInvalidAttempt) {
			t.Fatal("validator and bindings disagreed", row.name, err)
		}
	}
	for name, change := range map[string]func(*mfa.ContinuationSpec){
		"tenant":              func(s *mfa.ContinuationSpec) { s.TenantID = "foreign" },
		"primary command":     func(s *mfa.ContinuationSpec) { s.PrimaryProofID = "foreign-proof" },
		"verification origin": func(s *mfa.ContinuationSpec) { s.VerificationCommandID = "AgICAgICAgICAgICAgICAg" },
		"challenged": func(s *mfa.ContinuationSpec) {
			s.State, s.Version, s.AttemptsRemaining = mfa.Challenged, 2, 2
		},
	} {
		spec := want
		change(&spec)
		foreign, err := mfa.NewPartialAuthContinuation(spec)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := otp.NewMFASigninResult(issuance, recovery, foreign, capability.Proof{}); !errors.Is(err, otp.ErrInvalidAttempt) || !reflect.DeepEqual(out, otp.SigninResult{}) {
			t.Fatal("foreign continuation scope was accepted", name, err)
		}
	}
	if out, err := otp.NewMFASigninResult(issuance, recovery, mfa.PartialAuthContinuation{}, capability.Proof{}); !errors.Is(err, otp.ErrInvalidAttempt) || !reflect.DeepEqual(out, otp.SigninResult{}) {
		t.Fatal("a zero continuation was accepted", err)
	}
}
