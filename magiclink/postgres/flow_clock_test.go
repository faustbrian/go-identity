package magiclinkpostgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type magicLinkClockCase struct {
	name  string
	now   time.Time
	valid bool
}

func magicLinkClockCases(stamp, deadline time.Time) []magicLinkClockCase {
	return []magicLinkClockCase{
		{"clock trails the other clock's stamp", stamp.Add(-100 * time.Millisecond), true},
		{"clock trails beyond the maximum lead", stamp.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"clock at the stamp", stamp, true},
		{"clock just before the deadline", deadline.Add(-time.Nanosecond), true},
		{"clock at the deadline", deadline, false},
	}
}

func runMagicLinkClockCases(t *testing.T, stamp, deadline time.Time, valid func(time.Time) bool) {
	t.Helper()
	for _, tc := range magicLinkClockCases(stamp, deadline) {
		t.Run(tc.name, func(t *testing.T) {
			if got := valid(tc.now); got != tc.valid {
				t.Fatalf("valid=%v, want %v", got, tc.valid)
			}
		})
	}
}

func magicLinkClockFlow(t *testing.T, issued time.Time) (session.PreAuthTransaction, session.PreAuthTransactionSpec) {
	t.Helper()
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: session.PreAuthBinding{ID: "CQkJCQkJCQkJCQkJCQkJCQ", Intent: session.PreAuthIntent{TenantID: "tenant", Action: "identity.magic-link.consume", Origin: "https://app.test", CallbackURL: "https://app.test/login", Nonce: [32]byte{1}, Remember: remember, PolicyID: "policy", PolicyVersion: 1}, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, Cookie: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := flow.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	return flow, spec
}

// Magic-link request and consume commit checks judge the application-stamped
// browser flow (admitFlow) and risk admission (CheckAt) on database time.
func TestBrowserInstantJudgesOnlyDeadlinesOnDatabaseTime(t *testing.T) {
	stamp := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	flow, spec := magicLinkClockFlow(t, stamp)
	admitted := stamp.Add(-time.Millisecond)
	runMagicLinkClockCases(t, stamp, spec.Binding.ExpiresAt, func(database time.Time) bool {
		at, err := browserInstant(database, flow, admitted)
		return err == nil && flow.Check(at, spec.Binding, spec.Cookie) == nil && !at.Before(admitted)
	})
}

// Delivery generation and pre-Work consume checks judge the database-stamped
// grant on the application clock: Verify and Possession.Authorize deny
// now.Before(IssuedAt) and !now.Before(ExpiresAt).
func TestGrantInstantJudgesDatabaseStampOnApplicationClock(t *testing.T) {
	issued := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	expires := issued.Add(15 * time.Minute)
	runMagicLinkClockCases(t, issued, expires, func(application time.Time) bool {
		at, err := grantInstant(application, issued)
		return err == nil && !at.Before(issued) && at.Before(expires)
	})
}

// Consumption bounds the database-stamped grant by the application-stamped
// browser flow, both in whole seconds.
func TestGrantIssuedWithinFlowDoesNotOrderTwoClocks(t *testing.T) {
	grant := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		flow  time.Time
		valid bool
	}{
		{"flow stamped before the grant", grant.Add(-time.Minute), true},
		{"database trails across a second boundary", grant.Add(time.Second + 50*time.Millisecond), true},
		{"flow at the maximum lead", grant.Add(identity.MaximumStampLead), true},
		{"flow beyond the maximum lead", grant.Add(identity.MaximumStampLead + time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := grantIssuedWithinFlow(grant, tc.flow); got != tc.valid {
				t.Fatalf("valid=%v, want %v", got, tc.valid)
			}
		})
	}
}
