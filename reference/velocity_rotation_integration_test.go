//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskvalkey "github.com/faustbrian/go-identity/risk/valkey"
)

// Digest-key rotation keeps one logical counter per dimension across an owner
// replacement: after rotating to [v2, v1] the original window keeps counting,
// so a key-version change cannot reset an attacker's budget. Retiring v1 while
// replayed history still names it refuses recovery with ErrInvalidCounterCommand
// instead of starting fresh counters; a tenant with no v1 history still
// recovers under v2 alone. Run with the testenv valkey-tls fixture.
func TestReferenceVelocityDigestKeyRotationKeepsHistory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	f := newLiveStoresTopology(t, ctx, riskvalkey.TopologyReplicatedPrimary)
	for _, tenant := range []string{"tenant", "other"} {
		if store, err := f.stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
			t.Fatal("fresh fixture granted velocity admission without coverage", tenant)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, "UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'"); err != nil {
		t.Fatal("historical-origin fixture setup failed")
	}
	wait(ctx, t, 6*time.Second)
	original, err := f.stores.RecoverVelocity(ctx, "tenant")
	if err != nil || original == nil {
		t.Fatal("covered fixture could not activate the original owner", err)
	}
	debit := func(g liveStores, store risk.CounterStore, attempt string, want uint64) []risk.Counter {
		t.Helper()
		command := liveCommand(t, liveCoordinator(t, g, store), attempt)
		result, err := store.Mutate(ctx, command)
		outcome, snapshot, declarationErr := result.Declaration(command)
		if err != nil || declarationErr != nil || outcome != risk.CounterCommitted || len(snapshot) != 4 {
			t.Fatal("debit did not commit a complete declaration", attempt, err, declarationErr)
		}
		for _, counter := range snapshot {
			if counter.Value != want {
				t.Fatal("rotation changed the logical counter", attempt, counter.Value, want)
			}
		}
		return snapshot
	}
	first := debit(f, original, "rotation-before", 1)

	// replace closes the current owner, lets its lease expire, and composes a
	// new owner over the same primary and Valkey with the given keys.
	replace := func(current liveStores, keys []risk.CounterDigestKey) liveStores {
		t.Helper()
		if err := current.stores.Close(ctx); err != nil {
			t.Fatal("owner did not close", err)
		}
		wait(ctx, t, 6*time.Second)
		next := current
		next.config.Velocity.Native.Keys = keys
		stores, err := reference.ComposeStores(next.config, reference.ReferenceDependencies{PostgreSQL: f.pool})
		if err != nil {
			t.Fatal("replacement owner could not compose", err)
		}
		t.Cleanup(func() {
			cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
			_ = stores.Close(cleanup)
		})
		next.stores = stores
		return next
	}
	v1 := f.config.Velocity.Native.Keys[0]
	v2, err := risk.NewCounterDigestKey(2, bytes.Repeat([]byte{11}, 32))
	if err != nil {
		t.Fatal(err)
	}

	rotated := replace(f, []risk.CounterDigestKey{v2, v1})
	store, err := rotated.stores.RecoverVelocity(ctx, "tenant")
	if err != nil || store == nil {
		t.Fatal("rotated owner could not recover the original history", err)
	}
	second := debit(rotated, store, "rotation-after", 2)
	for i := range second {
		if !second[i].WindowStartedAt.Equal(first[i].WindowStartedAt) || !second[i].WindowExpiresAt.Equal(first[i].WindowExpiresAt) {
			t.Fatal("rotation started a new window instead of continuing the original")
		}
	}

	// Recovery replays history that names v1, so retiring v1 refuses recovery
	// outright rather than rebuilding counters from zero under v2.
	retired := replace(rotated, []risk.CounterDigestKey{v2})
	if store, err := retired.stores.RecoverVelocity(ctx, "tenant"); !errors.Is(err, risk.ErrInvalidCounterCommand) || store != nil {
		t.Fatal("retiring v1 with replayed v1 history did not refuse recovery as an invalid counter command", err)
	}
	// Control: the same v2-only owner recovers a tenant whose history never
	// named v1, so the refusal above is caused by the retired key.
	if store, err := retired.stores.RecoverVelocity(ctx, "other"); err != nil || store == nil {
		t.Fatal("v2-only owner could not recover a tenant without v1 history", err)
	}
}
