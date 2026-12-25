package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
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
	if err := velocityPublicationError(expired, driver); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("velocityPublicationError() = %v, want the deadline", err)
	}
	if err := velocityPublicationError(alive, driver); errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("velocityPublicationError() with time left = %v, want no deadline", err)
	}
}

// A committed CAPTCHA observation read before the deadline passed stays the
// original; only an uncommitted one becomes unavailable.
func TestCaptchaRecoveryKeepsACommittedObservation(t *testing.T) {
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	committed := identitypostgres.CommandRecord{Outcome: identity.CommitOutcomeCommitted}
	if got := captchaRecovery(expired, committed, nil); got != captchaRecoveredCommitted {
		t.Fatalf("captchaRecovery(committed, expired) = %v, want committed", got)
	}
	unknown := identitypostgres.CommandRecord{Outcome: identity.CommitOutcomeUnknown}
	if got := captchaRecovery(expired, unknown, nil); got != captchaRecoveryUnavailable {
		t.Fatalf("captchaRecovery(unknown, expired) = %v, want unavailable", got)
	}
}
