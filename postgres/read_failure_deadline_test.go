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

func TestReadFailureMapsAPassedDeadlineBeforeItsTimerFires(t *testing.T) {
	driver := errors.New("canceling statement due to user request")
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	if err := readFailure(expired, driver); !errors.As(err, new(identity.DeadlineExceededError)) {
		t.Fatalf("readFailure() = %v, want a deadline error", err)
	}
	// A genuine outage with time left stays unavailable.
	alive := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(time.Minute)}
	if err := readFailure(alive, driver); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatalf("readFailure() = %v, want unavailable", err)
	}
	if err := readFailure(context.Background(), driver); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatalf("readFailure() without a deadline = %v, want unavailable", err)
	}
}
