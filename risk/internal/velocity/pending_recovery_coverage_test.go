package velocity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// Pending recovery binds only an unbound journal with a reader, and recovery
// refuses a nil context or an unbound journal before any callback.
func TestPendingRecoveryRefusesIncompleteBinding(t *testing.T) {
	reader := func(context.Context, risk.CounterCommand) (Attempt, error) {
		t.Fatal("reader called")
		return Attempt{}, nil
	}
	if _, err := BindPendingRecovery(Journal{}, reader); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("a zero journal bound pending recovery", err)
	}
	check := func(context.Context, risk.CounterCommand) error {
		t.Fatal("check called")
		return nil
	}
	read := func(context.Context, risk.CounterCommand) (risk.CounterResult, error) {
		t.Fatal("read called")
		return risk.CounterResult{}, nil
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := RecoverPending(nil, Journal{}, risk.VelocityNativeIssuer{}, risk.CounterCommand{}, time.Second, check, read); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("recovery ran without a context or bound journal", err)
	}
}

// A mutation whose caller is cancelled once the original result is retained
// keeps that committed result and reports the cancellation, which the check
// right after retention catches.
func TestStoreReportsCancellationAfterRetention(t *testing.T) {
	f, s := newFixture(t, "committed", false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.cancel = cancel
	result, err := s.Mutate(ctx, f.command)
	outcome, _, declarationErr := result.Declaration(f.command)
	if !errors.Is(err, context.Canceled) || declarationErr != nil || outcome != risk.CounterCommitted || f.writes != 1 {
		t.Fatal("cancellation after retention lost the committed result or the cause", err, declarationErr)
	}
}

// A mutation whose caller is cancelled once its attempt is recorded reports
// the cancellation from the current-custody check and never invokes native.
func TestStoreReportsCancellationBeforeCurrentCustody(t *testing.T) {
	f, s := newFixture(t, "committed", false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.cancelOnRecord = cancel
	result, err := s.Mutate(ctx, f.command)
	if !errors.Is(err, context.Canceled) || result != (risk.CounterResult{}) || f.writes != 0 {
		t.Fatal("cancellation before current custody invoked native or lost the cause", err, f.writes)
	}
}
