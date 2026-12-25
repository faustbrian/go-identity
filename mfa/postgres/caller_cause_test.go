package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

// lateTimerContext has passed its deadline before its timer set Err, as when
// the driver cancels a statement at the deadline first.
type lateTimerContext struct{ context.Context }

func (lateTimerContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }
func (lateTimerContext) Err() error                  { return nil }

func TestUncommittedCauseKeepsCommittedResults(t *testing.T) {
	late := lateTimerContext{context.Background()}
	if err := uncommittedCause(late, identity.CommitOutcomeCommitted); err != nil {
		t.Fatal("a deadline after the commit replaced the committed result", err)
	}
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeUnknown, identity.CommitOutcomeInvalid, identity.CommitOutcomeInProgress} {
		if err := uncommittedCause(late, outcome); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("a passed deadline was not the caller's cause for an uncommitted outcome", outcome, err)
		}
	}
	if err := uncommittedCause(context.Background(), identity.CommitOutcomeUnknown); err != nil {
		t.Fatal("a live context reported a cause", err)
	}
}

func TestMFAReadFailuresReportAPassedDeadline(t *testing.T) {
	late := lateTimerContext{context.Background()}
	// Before CallerCause these mapped a driver cancel at the deadline to an
	// outage because the timer had not yet set Err.
	if err := securityKeyReadError(late); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("security-key read failure at the deadline reported an outage", err)
	}
	if err := enrollmentReadError(late); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("enrollment read failure at the deadline reported an outage", err)
	}
	if err := attemptStoreError(late, errors.New("canceled")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("attempt store failure at the deadline reported an outage", err)
	}
	committed := mfa.FactorUpdateResult{Outcome: identity.CommitOutcomeCommitted}
	var err error
	finishFactorMutation(late, &committed, &err)
	if err != nil {
		t.Fatal("a deadline after a committed factor update replaced its result", err)
	}
	unknown := mfa.FactorUpdateResult{Outcome: identity.CommitOutcomeUnknown}
	finishFactorMutation(late, &unknown, &err)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("an uncommitted factor update at the deadline did not report the caller's cause", err)
	}
}
