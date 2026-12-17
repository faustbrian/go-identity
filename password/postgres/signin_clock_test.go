package passwordpostgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

type signinClockCase struct {
	name     string
	database time.Time
	valid    bool
}

// signinClockCases checks one time decision against a database clock that
// trails the latest application stamp within and beyond the bounded lead,
// and against the earliest database-time deadline.
func signinClockCases(stamp, deadline time.Time) []signinClockCase {
	return []signinClockCase{
		{"database trails the application stamp", stamp.Add(-100 * time.Millisecond), true},
		{"database trails beyond the maximum lead", stamp.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database at the application stamp", stamp, true},
		{"database just before the deadline", deadline.Add(-time.Nanosecond), true},
		{"database at the deadline", deadline, false},
	}
}

func runSigninClockCases(t *testing.T, stamp, deadline time.Time, valid func(time.Time) bool) {
	t.Helper()
	for _, tc := range signinClockCases(stamp, deadline) {
		t.Run(tc.name, func(t *testing.T) {
			if got := valid(tc.database); got != tc.valid {
				t.Fatalf("valid=%v, want %v", got, tc.valid)
			}
		})
	}
}

func signinClockFlow(t *testing.T, issued time.Time) (session.PreAuthTransaction, session.PreAuthTransactionSpec) {
	t.Helper()
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: session.PreAuthBinding{ID: "CQkJCQkJCQkJCQkJCQkJCQ", Intent: session.PreAuthIntent{TenantID: "tenant", Action: "identity.password.signin", Origin: "https://identity.example", Nonce: [32]byte{1}, Remember: remember, PolicyID: "login", PolicyVersion: 7}, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, Cookie: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	return flow, spec
}

// The browser flow, the signed primary proof, the issued session and the
// risk admission were all stamped by the application clock. The password
// sign-in and MFA challenge commit checks judge them on database time.
func TestSigninFlowInstantJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	stamp := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	flow, spec := signinClockFlow(t, stamp)
	proofIssued, proofExpires := stamp.Add(-time.Millisecond), stamp.Add(2*time.Minute)
	runSigninClockCases(t, stamp, spec.Binding.ExpiresAt, func(database time.Time) bool {
		at, err := signinFlowInstant(database, flow, proofIssued)
		return err == nil && flow.Check(at, spec.Binding, spec.Cookie) == nil &&
			!at.Before(proofIssued) && at.Before(proofExpires)
	})
}

// The password sign-in commit judges the issued session with the flow and
// proof at one instant: the session's latest stamp leads the flow here.
func TestSigninSessionInstantJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	f := newTrustedDevicePasswordFixture(t)
	s, err := f.record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	flow, spec := signinClockFlow(t, s.IssuedAt.Add(-time.Second))
	runSigninClockCases(t, s.IssuedAt, spec.Binding.ExpiresAt, func(database time.Time) bool {
		at, err := signinSessionInstant(database, f.record, flow, f.primary.Proof.IssuedAt)
		if err != nil || flow.Check(at, spec.Binding, spec.Cookie) != nil {
			return false
		}
		_, err = f.record.Lifetime(at)
		return err == nil
	})
}

func TestMFASigninPrimaryTimeJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	f := newTrustedDevicePasswordFixture(t)
	continuation, err := newPartialAuthContinuationForTest(f)
	if err != nil {
		t.Fatal(err)
	}
	runSigninClockCases(t, f.scope.IssuedAt, f.primary.Proof.ExpiresAt, func(database time.Time) bool {
		return mfaSigninPrimaryTime(continuation, f.scope.IssuedAt, f.primary.Proof, database) == nil
	})
}

func TestTrustedDevicePrimaryTimeJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	f := newTrustedDevicePasswordFixture(t)
	spec, err := f.record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	runSigninClockCases(t, spec.IssuedAt, f.scope.ExpiresAt, func(database time.Time) bool {
		return trustedDevicePrimaryTimeValid(f.record, f.scope, f.primary.Proof, "identity", database)
	})
}

func newPartialAuthContinuationForTest(f trustedDevicePasswordFixture) (mfa.PartialAuthContinuation, error) {
	return mfa.NewPartialAuthContinuation(f.scope)
}
