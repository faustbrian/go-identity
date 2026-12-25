package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// pendingTimerContext has passed its deadline by the wall clock while its
// timer has not fired, so Err is still nil.
type pendingTimerContext struct {
	context.Context
	deadline time.Time
}

func (c pendingTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (pendingTimerContext) Err() error                    { return nil }

func TestCallerCause(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{"deadline passed before the timer fires", pendingTimerContext{context.Background(), time.Now().Add(-time.Millisecond)}, context.DeadlineExceeded},
		{"deadline still ahead", pendingTimerContext{context.Background(), time.Now().Add(time.Minute)}, nil},
		{"no deadline", context.Background(), nil},
		{"cancelled", cancelled, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := identity.CallerCause(tc.ctx); !errors.Is(got, tc.want) || (tc.want == nil) != (got == nil) {
				t.Fatalf("CallerCause() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestUncommittedCause(t *testing.T) {
	late := pendingTimerContext{context.Background(), time.Now().Add(-time.Millisecond)}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		outcome identity.CommitOutcome
		want    error
	}{
		{"committed, deadline passed after", late, identity.CommitOutcomeCommitted, nil},
		{"committed, cancelled after", cancelled, identity.CommitOutcomeCommitted, nil},
		{"unknown, deadline passed", late, identity.CommitOutcomeUnknown, context.DeadlineExceeded},
		{"not committed, cancelled", cancelled, identity.CommitOutcomeNotCommitted, context.Canceled},
		{"no outcome, deadline passed", late, identity.CommitOutcomeInvalid, context.DeadlineExceeded},
		{"unknown, no deadline", context.Background(), identity.CommitOutcomeUnknown, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := identity.UncommittedCause(tc.ctx, tc.outcome); !errors.Is(got, tc.want) || (tc.want == nil) != (got == nil) {
				t.Fatalf("UncommittedCause() = %v, want %v", got, tc.want)
			}
		})
	}
}
