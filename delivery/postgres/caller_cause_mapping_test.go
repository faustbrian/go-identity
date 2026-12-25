package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/delivery"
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
	if err := failureCause(expired, driver); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("failureCause(failed, expired) = %v, want the deadline", err)
	}
	if err := failureCause(alive, driver); err != nil {
		t.Fatalf("failureCause(failed, time left) = %v, want nil", err)
	}
	// A call that succeeded keeps its result while the context is live.
	if err := failureCause(expired, nil); err != nil {
		t.Fatalf("failureCause(succeeded, expired) = %v, want nil", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := failureCause(cancelled, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("failureCause(succeeded, cancelled) = %v, want the cancellation", err)
	}
	if err := attemptFailure(expired, driver); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("attemptFailure() = %v, want the deadline", err)
	}
	if err := attemptFailure(alive, driver); errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("attemptFailure() with time left = %v, want no deadline", err)
	}
}

func TestAdmissionReadFailureReportsAPassedDeadline(t *testing.T) {
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	alive := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(time.Minute)}
	if err := admissionReadFailure(expired); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("admissionReadFailure(expired) = %v, want the deadline", err)
	}
	if err := admissionReadFailure(alive); !errors.Is(err, delivery.ErrUnavailable) {
		t.Fatalf("admissionReadFailure(live) = %v, want unavailable", err)
	}
}
