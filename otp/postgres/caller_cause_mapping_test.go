package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// pendingTimerContext has passed its deadline by the wall clock while its
// timer has not fired, so Err is still nil: the window in which the driver
// can already have cancelled a statement at the deadline.
type pendingTimerContext struct {
	context.Context
	deadline time.Time
}

func (c pendingTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (pendingTimerContext) Err() error                    { return nil }

func TestFailureMappingReportsAPassedDeadline(t *testing.T) {
	driver := errors.New("canceling statement due to user request")
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	alive := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(time.Minute)}
	var _ identity.UnavailableError
	if err := custodyFailure(expired); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("custodyFailure() = %v, want the deadline", err)
	}
	if err := challengeFailure(expired); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("challengeFailure() = %v, want the deadline", err)
	}
	if err := custodyFailure(alive); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("custodyFailure() with time left = %v, want unavailable", err)
	}
	_ = driver
}

// A committed result is final: a deadline passing after it never replaces
// it, while an uncommitted result still reports the caller's cause.
func TestUncommittedCauseKeepsACommittedResult(t *testing.T) {
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	if err := uncommittedCause(expired, identity.CommitOutcomeCommitted); err != nil {
		t.Fatalf("uncommittedCause(committed) = %v, want nil", err)
	}
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict} {
		if err := uncommittedCause(expired, outcome); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("uncommittedCause(%v) = %v, want the deadline", outcome, err)
		}
	}
}
