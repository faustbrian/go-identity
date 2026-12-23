package session_test

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// An OTP session is stamped on database time inside the commit, and the
// issuer then judges it on its application clock. An application clock that
// trails the database within identity.MaximumStampLead must not withhold the
// committed session; a stamp beyond that lead must, and the continuation
// deadline still applies.
func TestOTPIssuerJudgesTheDatabaseStampThroughTheBoundedLead(t *testing.T) {
	for _, tc := range []struct {
		name      string
		app       func(issued, until time.Time) time.Time
		delivered bool
	}{
		{"application trails by 100ms", func(issued, _ time.Time) time.Time { return issued.Add(-100 * time.Millisecond) }, true},
		{"application trails by the maximum lead", func(issued, _ time.Time) time.Time { return issued.Add(-identity.MaximumStampLead) }, true},
		{"application trails beyond the maximum lead", func(issued, _ time.Time) time.Time { return issued.Add(-identity.MaximumStampLead - time.Nanosecond) }, false},
		{"application leads by 100ms", func(issued, _ time.Time) time.Time { return issued.Add(100 * time.Millisecond) }, true},
		{"application at the continuation deadline", func(_, until time.Time) time.Time { return until }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, prepared, command, executor, clock := otpIssuerFixture(t, true, true)
			bound, err := issuer.BindOTP(prepared, command)
			if err != nil {
				t.Fatal(err)
			}
			executor.execute = func(_ context.Context, r session.IssueRequest) (session.IssueExecution, error) {
				result := committedOTPIssue(t, r)
				spec, err := result.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				p, err := result.Session.OTPAuthentication().Bindings()
				if err != nil {
					t.Fatal(err)
				}
				clock.now = tc.app(spec.IssuedAt, p.ValidUntil)
				return result, nil
			}
			got, err := issuer.Issue(context.Background(), bound)
			if got.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("commit outcome changed", got.CommitOutcome, err)
			}
			if tc.delivered && err != nil {
				t.Fatal("committed session withheld within the maximum stamp lead", err)
			}
			if !tc.delivered {
				if err == nil {
					t.Fatal("committed session delivered beyond the bound or deadline")
				}
				requireNoIssuedToken(t, got)
			}
		})
	}
}
