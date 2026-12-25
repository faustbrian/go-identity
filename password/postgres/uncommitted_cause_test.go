package passwordpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
)

// lateTimerContext models a context whose deadline has passed while its
// timer has not yet run, so Err still reports nil.
type lateTimerContext struct {
	context.Context
	deadline time.Time
}

func (c lateTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (lateTimerContext) Err() error                    { return nil }

func TestUncommittedCause(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	live, stop := context.WithTimeout(context.Background(), time.Hour)
	defer stop()
	late := lateTimerContext{context.Background(), time.Now().Add(-time.Millisecond)}
	for name, c := range map[string]struct {
		ctx     context.Context
		outcome identity.CommitOutcome
		want    error
	}{
		"passed deadline before timer, unknown": {late, identity.CommitOutcomeUnknown, context.DeadlineExceeded},
		"passed deadline before timer, none":    {late, identity.CommitOutcomeInvalid, context.DeadlineExceeded},
		"committed, deadline passed after":      {late, identity.CommitOutcomeCommitted, nil},
		"committed, cancelled after":            {cancelled, identity.CommitOutcomeCommitted, nil},
		"cancelled, not committed":              {cancelled, identity.CommitOutcomeNotCommitted, context.Canceled},
		"time left":                             {live, identity.CommitOutcomeUnknown, nil},
		"no deadline":                           {context.Background(), identity.CommitOutcomeUnknown, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got := uncommittedCause(c.ctx, c.outcome)
			if c.want == nil && got != nil || c.want != nil && !errors.Is(got, c.want) {
				t.Fatalf("uncommittedCause = %v, want %v", got, c.want)
			}
		})
	}
	if !errors.Is(readerFailure(late), context.DeadlineExceeded) || !errors.Is(readerFailure(live), password.ErrPasswordWork) {
		t.Fatal("readerFailure lost the passed deadline or reported time left as a deadline")
	}
}

func TestSettleCommittedPastDeadline(t *testing.T) {
	late := lateTimerContext{context.Background(), time.Now().Add(-time.Millisecond)}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("reset request committed", func(t *testing.T) {
		out, err := password.ResetRequestResult{CommandID: id, Outcome: identity.CommitOutcomeCommitted, Accepted: true}, error(nil)
		settleResetRequest(late, &out, &err)
		if err != nil || !out.Accepted || out.Validate() != nil {
			t.Fatalf("committed reset request lost acceptance: %v", err)
		}
	})
	t.Run("reset request unknown", func(t *testing.T) {
		out, err := password.ResetRequestResult{CommandID: id, Outcome: identity.CommitOutcomeUnknown}, error(identity.UnavailableError{})
		settleResetRequest(late, &out, &err)
		if !errors.Is(err, context.DeadlineExceeded) || out.Accepted || out.Outcome != identity.CommitOutcomeUnknown {
			t.Fatalf("unknown reset request lost the caller deadline: %v", err)
		}
	})
	t.Run("signup recovery committed", func(t *testing.T) {
		result, err := password.SignupResult{Outcome: identity.CommitOutcomeCommitted, SubjectID: "signup-user"}, error(nil)
		settleSignupRecovery(late, &result, &err)
		if err != nil || result.SubjectID != "signup-user" || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatalf("committed signup recovery was zeroed: %v", err)
		}
	})
	t.Run("signup recovery unknown", func(t *testing.T) {
		result, err := password.SignupResult{Outcome: identity.CommitOutcomeUnknown, SubjectID: "signup-user"}, error(identity.UnavailableError{})
		settleSignupRecovery(late, &result, &err)
		if !errors.Is(err, context.DeadlineExceeded) || result.Outcome != identity.CommitOutcomeUnknown || result.SubjectID != "signup-user" {
			t.Fatalf("unknown signup recovery lost its observation or the caller deadline: %v", err)
		}
	})
	t.Run("signup recovery not committed", func(t *testing.T) {
		result, err := password.SignupResult{Outcome: identity.CommitOutcomeNotCommitted, SubjectID: "signup-user"}, error(identity.UnavailableError{})
		settleSignupRecovery(late, &result, &err)
		if !errors.Is(err, context.DeadlineExceeded) || result.SubjectID != "" || result.Outcome != 0 {
			t.Fatalf("uncommitted signup recovery kept its result: %v", err)
		}
	})
}
