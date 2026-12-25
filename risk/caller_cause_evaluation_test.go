package risk

import (
	"context"
	"errors"
	"testing"
	"time"
)

// pendingTimerContext has passed its deadline by the wall clock while its
// timer has not fired, so Err is still nil: the window in which a provider
// or driver can already have failed at the deadline.
type pendingTimerContext struct {
	context.Context
	deadline time.Time
}

func (c pendingTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (pendingTimerContext) Err() error                    { return nil }

// A source read that fails once the caller's deadline has passed reports the
// deadline instead of an unavailable signal that policy denies; with time
// left the same failure still denies.
func TestEvaluatorReportsAReadFailedAtTheCallersDeadline(t *testing.T) {
	cfg := evaluatorConfig(t)
	cfg.Sources[0].Read = func(_ context.Context, c Context) (Signal, error) {
		return testSignal(c, "status", SignalClean), errors.New("canceling statement due to user request")
	}
	e, err := NewEvaluator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	got, err := e.Evaluate(expired, EvaluateRequest{Context: testContext(), Phase: NonIssuing})
	if !errors.Is(err, context.DeadlineExceeded) || got.Decision.Action == Deny {
		t.Fatalf("Evaluate(expired) = %v, %v; want the deadline, not a denial", got.Decision.Action, err)
	}
	got, err = e.Evaluate(context.Background(), EvaluateRequest{Context: testContext(), Phase: NonIssuing})
	if err != nil || got.Decision.Action != Deny {
		t.Fatalf("Evaluate(live) = %v, %v; want a denial", got.Decision.Action, err)
	}
}

func TestCarrierReportsAReadFailedAtTheCallersDeadline(t *testing.T) {
	now := testContext().Now
	config := carrierConfig(t, &now)
	config.Sources[0].Read = func(context.Context, CarrierRequest) (CarrierObservation, error) {
		return CarrierObservation{}, errors.New("canceling statement due to user request")
	}
	e, err := NewCarrierEvaluator(config)
	if err != nil {
		t.Fatal(err)
	}
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	if _, err := e.Assess(expired, CarrierRequest{Binding: phoneBinding(), Phase: PhoneResetInitiation}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Assess(expired) = %v; want the deadline", err)
	}
	got, err := e.Assess(context.Background(), CarrierRequest{Binding: phoneBinding(), Phase: PhoneResetInitiation})
	if err != nil || got.Metadata().Decision != Deny {
		t.Fatalf("Assess(live) = %v; want a denial", err)
	}
}

// An independent-factor resolver that fails once the deadline has passed
// reports the deadline instead of withholding the step-up into a denial.
func TestEvaluatorReportsAFactorReadFailedAtTheDeadline(t *testing.T) {
	cfg := evaluatorConfig(t)
	cfg.IndependentFactor = func(context.Context, Context) (bool, error) {
		return false, errors.New("canceling statement due to user request")
	}
	e, err := NewEvaluator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := testContext()
	c.Operation = "identity.profile.get"
	expired := pendingTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	if got, err := e.Evaluate(expired, EvaluateRequest{Context: c, Phase: NonIssuing}); !errors.Is(err, context.DeadlineExceeded) || got.Decision.Action == Deny {
		t.Fatalf("Evaluate(expired) = %v, %v; want the deadline", got.Decision.Action, err)
	}
}
