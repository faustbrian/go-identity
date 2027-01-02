package risk

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Zero use and claim values project to zero, and a precheck whose clock
// reaches the deadline between its two reads refuses the use.
func TestCaptchaUseZeroValuesAndPrecheckDeadline(t *testing.T) {
	if (CaptchaEvidenceUse{}).Prepared().Signature != ([32]byte{}) || (CaptchaEvidenceUseClaim{}).Prepared().Signature != ([32]byte{}) {
		t.Fatal("zero use custody projected state")
	}
	f := newCaptchaUseResolutionFixture(t)
	f.issuer.state.config.Clock = jumpingClock(f.now, 1, f.issuer.state.config.Timeout)
	if got, err := f.issuer.PrecheckUse(t.Context(), f.original, f.consumer, f.record); got.state != nil || !errors.Is(err, ErrInvalidEvidenceExecution) {
		t.Fatal("a precheck past its deadline admitted the use", err)
	}
}

// Use preparation refuses an unusable clock, reports cancellation behind a
// panicking resolver, and refuses cancellation arriving after the precheck.
func TestCaptchaPrepareUseRefusals(t *testing.T) {
	f := newCaptchaUseResolutionFixture(t)
	f.issuer.state.config.Clock = func() time.Time { return time.Time{} }
	if got, err := f.issuer.PrepareUse(t.Context(), f.intent, f.consumer); got.state != nil || !errors.Is(err, ErrInvalidContext) {
		t.Fatal("use prepared with an unusable clock", err)
	}
	f = newCaptchaUseResolutionFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	f.resolve = func(context.Context, CaptchaEvidenceIntent) (CaptchaEvidenceExecution, error) {
		cancel()
		panic("resolver failed")
	}
	if got, err := f.issuer.PrepareUse(ctx, f.intent, f.consumer); got.state != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation behind a panicking resolver was lost", err)
	}
	f = newCaptchaUseResolutionFixture(t)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	// Reads: start, after resolution, the precheck's two reads, then finish.
	calls := 0
	f.issuer.state.config.Clock = func() time.Time {
		calls++
		if calls == 5 {
			cancel()
		}
		return f.now
	}
	if got, err := f.issuer.PrepareUse(ctx, f.intent, f.consumer); got.state != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation after the precheck admitted the use", err)
	}
}

// The password signal refuses a nil context and an operation outside the
// catalog, and a password signal may carry no retry delay.
func TestPasswordSignalRefusals(t *testing.T) {
	p, err := NewPolicy(testPolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := p.PasswordSignal(nil, testContext(), PasswordObservation{}); !errors.Is(err, ErrInvalidContext) {
		t.Fatal("nil context signalled", err)
	}
	c := testContext()
	c.Operation = "identity.unknown"
	if _, err := p.PasswordSignal(context.Background(), c, PasswordObservation{}); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("an operation outside the catalog signalled", err)
	}
	if validPasswordSignal(Signal{RetryAfter: time.Second}, testContext(), Profile{}, time.Minute) {
		t.Fatal("a password signal with a retry delay was valid")
	}
}
