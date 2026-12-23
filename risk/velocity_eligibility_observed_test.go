package risk_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// A primary-timed eligibility returns the primary time from the same
// authenticated check, never a caller or local clock, and fails closed.
func TestVelocityEligibilityObservedReturnsPrimaryTime(t *testing.T) {
	j, _, native, verifier := risk.NewVelocityRecoveryAuthorities()
	lb, b := publicationFacts()
	ok := func(context.Context) error { return nil }
	l, _ := j.Lease(lb, ok)
	c, _ := j.Closure(l, b, ok)
	p, _ := native.AcknowledgePublication(context.Background(), l, c)
	k, _ := j.AcknowledgeConfirmation(context.Background(), l, c, p, ok)
	a, _ := native.AcknowledgeNativeConfirmation(context.Background(), l, c, p, k)

	primary := time.Date(2026, 12, 23, 1, 2, 3, 4000, time.UTC)
	healthy := true
	calls := 0
	timed := func(context.Context) (time.Time, error) {
		calls++
		if !healthy {
			return time.Time{}, errors.New("private primary failure")
		}
		return primary.Add(time.Duration(calls) * time.Second), nil
	}
	h, err := j.AcknowledgeObservedEligibility(context.Background(), l, c, p, k, a, timed)
	if err != nil {
		t.Fatal(err)
	}
	got, observed, err := verifier.EligibilityObserved(context.Background(), l, c, p, k, a, h)
	if err != nil || got != b || !observed.Equal(primary.Add(2*time.Second)) || observed.Location() != time.UTC {
		t.Fatal("observed eligibility did not return the authenticated check's primary time", err, observed)
	}
	// The ordinary verifier still works on a timed eligibility.
	if got, err := verifier.Eligibility(context.Background(), l, c, p, k, a, h); err != nil || got != b {
		t.Fatal("timed eligibility broke the ordinary check", err)
	}
	healthy = false
	if got, observed, err := verifier.EligibilityObserved(context.Background(), l, c, p, k, a, h); !errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || got != (risk.VelocityClosureBinding{}) || !observed.IsZero() {
		t.Fatal("unavailable primary returned an observation", err)
	}
	// An untimed eligibility has no primary time to report.
	plain, err := j.AcknowledgeEligibility(context.Background(), l, c, p, k, a, ok)
	if err != nil {
		t.Fatal(err)
	}
	if _, observed, err := verifier.EligibilityObserved(context.Background(), l, c, p, k, a, plain); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || !observed.IsZero() {
		t.Fatal("untimed eligibility reported an observation time", err)
	}
	// A zero or non-UTC primary time is refused: at acknowledgement, and when a
	// checker that was valid at acknowledgement later reports a bad time.
	for _, bad := range []time.Time{{}, primary.In(time.FixedZone("x", 0)), primary.In(time.FixedZone("x", 3600))} {
		bad := bad
		if h, err := j.AcknowledgeObservedEligibility(context.Background(), l, c, p, k, a, func(context.Context) (time.Time, error) { return bad, nil }); !errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || h != (risk.VelocityEligibility{}) {
			t.Fatal("acknowledgement accepted an invalid primary time", bad, err)
		}
		var call int
		h, err := j.AcknowledgeObservedEligibility(context.Background(), l, c, p, k, a, func(context.Context) (time.Time, error) {
			call++
			if call == 1 {
				return primary, nil
			}
			return bad, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if got, observed, err := verifier.EligibilityObserved(context.Background(), l, c, p, k, a, h); !errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || got != (risk.VelocityClosureBinding{}) || !observed.IsZero() {
			t.Fatal("later invalid primary time returned an observation", bad, err)
		}
	}
	// A nil timed checker is refused.
	if h, err := j.AcknowledgeObservedEligibility(context.Background(), l, c, p, k, a, nil); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || h != (risk.VelocityEligibility{}) {
		t.Fatal("nil timed checker accepted", err)
	}
	// A cancelled context returns cancellation and no observation.
	valid := func(context.Context) (time.Time, error) { return primary, nil }
	h, err = j.AcknowledgeObservedEligibility(context.Background(), l, c, p, k, a, valid)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if got, observed, err := verifier.EligibilityObserved(cancelled, l, c, p, k, a, h); !errors.Is(err, context.Canceled) || got != (risk.VelocityClosureBinding{}) || !observed.IsZero() {
		t.Fatal("cancelled observation returned a result", err)
	}
	// A foreign native acknowledgement cannot borrow this eligibility.
	k2, _ := j.AcknowledgeConfirmation(context.Background(), l, c, p, ok)
	foreign, err := native.AcknowledgeNativeConfirmation(context.Background(), l, c, p, k2)
	if err != nil {
		t.Fatal(err)
	}
	if got, observed, err := verifier.EligibilityObserved(context.Background(), l, c, p, k2, foreign, h); !errors.Is(err, risk.ErrInvalidVelocityRecovery) || got != (risk.VelocityClosureBinding{}) || !observed.IsZero() {
		t.Fatal("foreign acknowledgement borrowed the observed eligibility", err)
	}
}
