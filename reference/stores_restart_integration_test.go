//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
)

// Coverage provenance is the same explicit historical-origin fixture used by
// TestReferenceHistoricalFixtureRecoversOriginalOutcome, not a fresh-hour proof.
// Lease and native marker expiration, however, use their actual server clocks.
func TestReferenceExpiredVelocityOwnerReplacementPreservesOriginalHistory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	f := newLiveStores(t, ctx)
	if store, err := f.stores.RecoverVelocity(ctx, "tenant"); err == nil || store != nil {
		t.Fatal("fresh primary/native pair admitted without journal coverage")
	}
	if _, err := f.pool.Raw().Exec(ctx, "UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'"); err != nil {
		t.Fatal("historical-origin fixture setup failed")
	}
	wait(ctx, t, 6*time.Second)
	originalStore, err := f.stores.RecoverVelocity(ctx, "tenant")
	if err != nil || originalStore == nil {
		t.Fatal("covered fixture could not activate original owner", err)
	}
	original := liveCommand(t, liveCoordinator(t, f, originalStore), "before-owner-replacement")
	result, err := originalStore.Mutate(ctx, original)
	outcome, snapshot, declarationErr := result.Declaration(original)
	if err != nil || declarationErr != nil || outcome != risk.CounterCommitted || len(snapshot) != 4 {
		t.Fatal("original owner did not commit its attempt", err, declarationErr)
	}
	for _, counter := range snapshot {
		if counter.Value != 1 || counter.WindowExpiresAt.Sub(counter.WindowStartedAt) != 5*time.Minute {
			t.Fatal("original attempt lacks exact initial counter facts")
		}
	}
	var originalPosition int64
	if err := f.pool.Raw().QueryRow(ctx, "SELECT replay_position FROM risk_store.velocity_attempts WHERE tenant_id='tenant' AND outcome='committed'").Scan(&originalPosition); err != nil || originalPosition <= 0 {
		t.Fatal("original terminal declaration lacks an authenticated change position")
	}

	var epoch []byte
	var generation int64
	var journalStarted, expires, now time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT epoch,generation::bigint,journal_started_at,lease_expires_at,clock_timestamp()
		FROM risk_store.velocity_epochs WHERE tenant_id='tenant' AND state='healthy'`).Scan(&epoch, &generation, &journalStarted, &expires, &now); err != nil || !expires.After(now) {
		t.Fatal("original activation lacks a live absolute primary expiry")
	}
	history := referenceVelocityCommittedHistory(t, ctx, f)
	if err := f.stores.Close(ctx); err != nil {
		t.Fatal("original process owner did not close", err)
	}

	// publication.lua and confirmation.lua retain this same lease expiry with
	// PXAT rounded up to milliseconds. The fixture's six-second wait exceeds
	// its actual five-second lease without changing either service's clock.
	wait(ctx, t, 6*time.Second)
	var retainedExpiry time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT lease_expires_at,clock_timestamp()
		FROM risk_store.velocity_epochs WHERE tenant_id='tenant' AND epoch=$1`, epoch).Scan(&retainedExpiry, &now); err != nil || !retainedExpiry.Equal(expires) || !now.After(expires.Add(time.Millisecond)) {
		t.Fatal("original primary lease did not genuinely expire unchanged")
	}
	for _, counter := range snapshot {
		if !now.Before(counter.WindowExpiresAt) {
			t.Fatal("original counter window expired before owner replacement")
		}
	}

	replacement, err := reference.ComposeStores(f.config, reference.ReferenceDependencies{PostgreSQL: f.pool})
	if err != nil {
		t.Fatal("replacement process owner could not compose", err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if err := replacement.Close(cleanup); err != nil {
			t.Error("replacement process owner cleanup failed", err)
		}
	})
	// The new StoreSet has no predecessor custody. recovery_fence.lua cannot
	// overwrite any retained marker in that case, so success also establishes
	// that the original native activation marker has actually disappeared.
	recovered, err := replacement.RecoverVelocity(ctx, "tenant")
	if err != nil || recovered == nil {
		t.Fatal("expired primary/native pair could not recover under a new owner", err)
	}
	var replacementEpoch []byte
	var replacementGeneration, appliedGeneration, appliedPosition int64
	var retainedOrigin time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT epoch,generation::bigint,journal_started_at,applied_generation::bigint,applied_position
		FROM risk_store.velocity_epochs WHERE tenant_id='tenant' AND state='healthy'`).Scan(&replacementEpoch, &replacementGeneration, &retainedOrigin, &appliedGeneration, &appliedPosition); err != nil || bytes.Equal(epoch, replacementEpoch) || replacementGeneration != generation+1 || !retainedOrigin.Equal(journalStarted) || appliedGeneration != replacementGeneration || appliedPosition != originalPosition {
		t.Fatal("replacement did not reapply original history under fresh generation custody")
	}
	var retired bool
	if err := f.pool.Raw().QueryRow(ctx, "SELECT state='retired' FROM risk_store.velocity_epochs WHERE tenant_id='tenant' AND epoch=$1", epoch).Scan(&retired); err != nil || !retired {
		t.Fatal("original recovery epoch was not retired")
	}
	if referenceVelocityCommittedHistory(t, ctx, f) != history {
		t.Fatal("owner replacement changed original committed history")
	}
	replay, err := recovered.Mutate(ctx, original)
	replayedOutcome, replayedSnapshot, declarationErr := replay.Declaration(original)
	if err != nil || declarationErr != nil || replayedOutcome != outcome || !sameCounters(snapshot, replayedSnapshot) {
		t.Fatal("replacement replay changed original outcome, count, or absolute window", err, declarationErr)
	}
	if referenceVelocityCommittedHistory(t, ctx, f) != history {
		t.Fatal("original replay changed or duplicated committed primary history")
	}

	next := liveCommand(t, liveCoordinator(t, f, recovered), "after-owner-replacement")
	nextResult, err := recovered.Mutate(ctx, next)
	nextOutcome, nextSnapshot, declarationErr := nextResult.Declaration(next)
	if err != nil || declarationErr != nil || nextOutcome != risk.CounterCommitted || len(nextSnapshot) != len(snapshot) {
		t.Fatal("replacement could not commit the next legitimate attempt", err, declarationErr)
	}
	for _, counter := range nextSnapshot {
		matched := false
		for _, originalCounter := range snapshot {
			if counter.Kind == originalCounter.Kind {
				matched = counter.Value == originalCounter.Value+1 && counter.WindowStartedAt.Equal(originalCounter.WindowStartedAt) && counter.WindowExpiresAt.Equal(originalCounter.WindowExpiresAt)
			}
		}
		if !matched {
			t.Fatal("next attempt forgot, doubled, or renewed the original counter")
		}
	}
	retried, err := recovered.Mutate(ctx, next)
	retriedOutcome, retriedSnapshot, declarationErr := retried.Declaration(next)
	if err != nil || declarationErr != nil || retriedOutcome != nextOutcome || !sameCounters(nextSnapshot, retriedSnapshot) {
		t.Fatal("next attempt retry caused another increment or changed expiry", err, declarationErr)
	}
	var attempts, committed int
	if err := f.pool.Raw().QueryRow(ctx, "SELECT count(*),count(*) FILTER (WHERE outcome='committed') FROM risk_store.velocity_attempts").Scan(&attempts, &committed); err != nil || attempts != 2 || committed != 2 {
		t.Fatal("replacement or retries created more than the two legitimate attempts")
	}
}

func referenceVelocityCommittedHistory(t *testing.T, ctx context.Context, f liveStores) string {
	t.Helper()
	const query = `SELECT jsonb_build_object(
		'attempts',(SELECT jsonb_agg(to_jsonb(a) ORDER BY sequence) FROM risk_store.velocity_attempts a),
		'targets',(SELECT jsonb_agg(to_jsonb(t) ORDER BY sequence,dimension) FROM risk_store.velocity_targets t),
		'snapshots',(SELECT jsonb_agg(to_jsonb(s) ORDER BY sequence,dimension) FROM risk_store.velocity_snapshots s),
		'aliases',(SELECT jsonb_agg(to_jsonb(a) ORDER BY sequence,dimension,key_rank) FROM risk_store.velocity_aliases a)
	)::text`
	var history string
	if err := f.pool.Raw().QueryRow(ctx, query).Scan(&history); err != nil {
		t.Fatal("cannot read original durable velocity history")
	}
	return history
}
