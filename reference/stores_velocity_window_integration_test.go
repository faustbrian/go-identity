//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func TestReferenceHistoricalFixtureVelocityWindowRolloverRetainsTerminalAttempt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const window = 2 * time.Second
	f := newLiveStoresAuthenticationWindow(t, ctx, true, window)
	if store, err := f.stores.RecoverVelocity(ctx, "tenant"); err == nil || store != nil {
		t.Fatal("fresh fixture incorrectly granted covered velocity admission")
	}
	// Like TestReferenceHistoricalFixtureRecoversOriginalOutcome, this selects
	// established historical coverage; the short debit window does not shorten
	// Reference's independent one-hour recovery coverage requirement.
	if _, err := f.pool.Raw().Exec(ctx, "UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'"); err != nil {
		t.Fatal("historical-origin fixture setup failed")
	}
	wait(ctx, t, 6*time.Second)
	store, err := f.stores.RecoverVelocity(ctx, "tenant")
	if err != nil || store == nil {
		t.Fatal("covered fixture could not activate exact owned pair", err)
	}
	coordinator := liveCoordinator(t, f, store)
	debit := func(attempt string) (risk.CounterCommand, risk.CounterOutcome, []risk.Counter) {
		t.Helper()
		command := liveCommand(t, coordinator, attempt)
		result, err := store.Mutate(ctx, command)
		outcome, snapshot, declarationErr := result.Declaration(command)
		if err != nil || declarationErr != nil || outcome != risk.CounterCommitted || len(snapshot) != 4 {
			t.Fatal("joint window debit did not retain a complete committed declaration", err, declarationErr)
		}
		return command, outcome, snapshot
	}

	original, originalOutcome, originalSnapshot := debit("window-original")
	originalStart := originalSnapshot[0].WindowStartedAt
	originalExpiry := originalSnapshot[0].WindowExpiresAt
	for _, counter := range originalSnapshot {
		if counter.Value != 1 || !counter.ObservedAt.Equal(originalStart) || !counter.WindowStartedAt.Equal(originalStart) || !counter.WindowExpiresAt.Equal(originalExpiry) || counter.WindowExpiresAt.Sub(counter.WindowStartedAt) != window {
			t.Fatal("first debit did not establish one exact server-time window")
		}
	}
	_, _, beforeSnapshot := debit("window-before-expiry")
	for _, counter := range beforeSnapshot {
		if counter.Value != 2 || !counter.ObservedAt.Before(originalExpiry) || !counter.WindowStartedAt.Equal(originalStart) || !counter.WindowExpiresAt.Equal(originalExpiry) {
			t.Fatal("new debit before original expiry reset or extended the original window")
		}
	}

	waitForReferenceVelocityPrimaryTime(t, ctx, f, originalExpiry)
	_, _, rolloverSnapshot := debit("window-first-after-expiry")
	newStart := rolloverSnapshot[0].WindowStartedAt
	newExpiry := rolloverSnapshot[0].WindowExpiresAt
	for _, counter := range rolloverSnapshot {
		if counter.Value != 1 || counter.ObservedAt.Before(originalExpiry) || !counter.ObservedAt.Equal(newStart) || !counter.WindowStartedAt.Equal(newStart) || !counter.WindowExpiresAt.Equal(newExpiry) || !newExpiry.After(originalExpiry) || newExpiry.Sub(newStart) != window {
			t.Fatal("first debit at or after original expiry did not establish a new count-one window")
		}
	}

	replayed, err := store.Mutate(ctx, original)
	replayOutcome, replaySnapshot, declarationErr := replayed.Declaration(original)
	if err != nil || declarationErr != nil || replayOutcome != originalOutcome || !sameCounters(replaySnapshot, originalSnapshot) {
		t.Fatal("expired terminal attempt was redone or lost its original classified snapshot", err, declarationErr)
	}
	preparedAgain := liveCommand(t, coordinator, "window-original")
	evaluated, err := coordinator.Mutate(ctx, preparedAgain)
	if err != nil || evaluated.Outcome != originalOutcome || evaluated.Signal.State != risk.SignalUnavailable {
		t.Fatal("expired original terminal facts became fresh admission evidence", err)
	}
	_, _, afterReplaySnapshot := debit("window-after-terminal-replay")
	for _, counter := range afterReplaySnapshot {
		if counter.Value != 2 || !counter.ObservedAt.Before(newExpiry) || !counter.WindowStartedAt.Equal(newStart) || !counter.WindowExpiresAt.Equal(newExpiry) {
			t.Fatal("terminal replay debited or changed the successor window")
		}
	}
	var attempts int
	if err := f.pool.Raw().QueryRow(ctx, "SELECT count(*) FROM risk_store.velocity_attempts").Scan(&attempts); err != nil || attempts != 4 {
		t.Fatal("window rollover or terminal replay created extra primary intents")
	}
}

func waitForReferenceVelocityPrimaryTime(t *testing.T, ctx context.Context, f liveStores, target time.Time) {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for {
		var now time.Time
		if err := f.pool.Raw().QueryRow(bounded, "SELECT clock_timestamp()").Scan(&now); err != nil {
			t.Fatal("cannot observe actual primary time for counter rollover")
		}
		if !now.Before(target) {
			return
		}
		wait(bounded, t, target.Sub(now))
	}
}
