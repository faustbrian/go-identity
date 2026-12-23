//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// OwnedEligibility's observed time is the primary's own clock for the current
// healthy-state read: it lies between primary timestamps taken around the
// call, is UTC, and disappears once the activation is invalidated.
func TestOwnedEligibilityObservedTimeIsPrimaryClock(t *testing.T) {
	ctx, config, _, _ := velocityUnavailableAuditFixture(t)
	journal, err := NewVelocityJournal(config)
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	f := prepareEmptyVelocityActivation(t, ctx, journal, string(tenant), [16]byte{191}, 20*time.Second)
	healthy, err := f.activate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	eligibility, err := f.r.OwnedEligibility(ctx, healthy, f.owned, f.closed, f.published, f.confirmed, f.ack)
	if err != nil {
		t.Fatal(err)
	}
	primaryNow := func() time.Time {
		t.Helper()
		var now time.Time
		if err := config.Pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		return now
	}
	verifier := f.r.state.nativeVerifier
	before := primaryNow()
	binding, observed, err := verifier.EligibilityObserved(ctx, f.owned, f.closed, f.published, f.confirmed, f.ack, eligibility)
	after := primaryNow()
	if err != nil || binding == (risk.VelocityClosureBinding{}) {
		t.Fatal("observed eligibility unavailable on a healthy activation", err)
	}
	if observed.Location() != time.UTC || observed.Before(before) || observed.After(after) {
		t.Fatal("observed time is not the primary clock of the check", before, observed, after)
	}
	if err := f.r.InvalidateHealthy(ctx, healthy); err != nil {
		t.Fatal(err)
	}
	if binding, observed, err := verifier.EligibilityObserved(ctx, f.owned, f.closed, f.published, f.confirmed, f.ack, eligibility); !errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || binding != (risk.VelocityClosureBinding{}) || !observed.IsZero() {
		t.Fatal("invalidated activation still reported an observation", err)
	}
}
