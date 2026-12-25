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
