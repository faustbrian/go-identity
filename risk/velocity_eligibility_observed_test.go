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
	// A zero or non-UTC primary time is refused.
	for _, bad := range []time.Time{{}, primary.In(time.FixedZone("x", 3600))} {
		bad := bad
		h, err := j.AcknowledgeObservedEligibility(context.Background(), l, c, p, k, a, func(context.Context) (time.Time, error) { return bad, nil })
		if err == nil {
			if _, observed, err := verifier.EligibilityObserved(context.Background(), l, c, p, k, a, h); err == nil || !observed.IsZero() {
				t.Fatal("invalid primary time accepted", bad)
			}
		}
	}
}
