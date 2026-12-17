package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func otpClockFlow(t *testing.T, issued time.Time) (session.PreAuthTransaction, session.PreAuthTransactionSpec) {
	t.Helper()
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: session.PreAuthBinding{ID: "CQkJCQkJCQkJCQkJCQkJCQ", Intent: session.PreAuthIntent{TenantID: "tenant", Action: "identity.otp.signin", Origin: "https://identity.example", Nonce: [32]byte{1}, Remember: remember, PolicyID: "login", PolicyVersion: 7}, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, Cookie: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	return flow, spec
}

// OTP sign-in checks and consumes the application-stamped browser flow on
// database time (flowTime). Only its expiry is a database-time decision.
func TestPreAuthFlowTimeJudgesOnlyExpiryOnDatabaseTime(t *testing.T) {
	stamp := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	flow, spec := otpClockFlow(t, stamp)
	for _, tc := range []struct {
		name     string
		database time.Time
		valid    bool
	}{
		{"database trails the flow stamp", stamp.Add(-100 * time.Millisecond), true},
		{"database trails beyond the maximum lead", stamp.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database at the flow stamp", stamp, true},
		{"database just before expiry", spec.Binding.ExpiresAt.Add(-time.Nanosecond), true},
		{"database at expiry", spec.Binding.ExpiresAt, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := preAuthFlowTimeValid(flow, tc.database); got != tc.valid {
				t.Fatalf("valid=%v, want %v", got, tc.valid)
			}
		})
	}
}

// A password MFA login challenge is stamped by the database clock; its
// original browser flow by the application clock.
func TestMFALoginSendWithinFlowDoesNotOrderTwoClocks(t *testing.T) {
	stamp := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	_, spec := otpClockFlow(t, stamp)
	expires := spec.Binding.ExpiresAt
	for _, tc := range []struct {
		name              string
		issued, expiresAt time.Time
		valid             bool
	}{
		{"database trails the flow stamp", stamp.Add(-100 * time.Millisecond), expires, true},
		{"database trails beyond the maximum lead", stamp.Add(-identity.MaximumStampLead - time.Nanosecond), expires, false},
		{"challenge after the flow stamp", stamp.Add(time.Second), expires, true},
		{"challenge ends with the flow", stamp, expires, true},
		{"challenge outlives the flow", stamp, expires.Add(time.Nanosecond), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mfaLoginSendWithinFlow(tc.issued, tc.expiresAt, spec); got != tc.valid {
				t.Fatalf("valid=%v, want %v", got, tc.valid)
			}
		})
	}
}
