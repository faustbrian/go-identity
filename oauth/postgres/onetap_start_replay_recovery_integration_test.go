//go:build integration

package postgres

import (
	"context"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// oneTapAbandonAtRisk returns a counter seam hook that ends the caller's
// context once, inside risk admission, after the start's journal entry is
// reserved; arm stores the cancel function of the attempt to abandon.
func oneTapAbandonAtRisk() (hook func(context.Context) error, arm func(context.CancelFunc), fired func() bool) {
	var abandon atomic.Pointer[context.CancelFunc]
	hook = func(ctx context.Context) error {
		if cancel := abandon.Swap(nil); cancel != nil {
			(*cancel)()
			return ctx.Err()
		}
		return nil
	}
	return hook, func(cancel context.CancelFunc) { abandon.Store(&cancel) }, func() bool { return abandon.Load() == nil }
}

// proveOneTapStartReplayRecovery drives one abandoned start through replays of
// its original keyed request. start runs that request; flows counts the
// start's flows.
func proveOneTapStartReplayRecovery(t *testing.T, ctx context.Context, pool *database.Pool, arm func(context.CancelFunc), fired func() bool,
	start func(context.Context) (OneTapStartResult, error), flows func() int) {
	t.Helper()
	before := flows()
	journaled := func() int {
		t.Helper()
		var n int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE purpose=$1`, oneTapStartOperationID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	commandsBefore := journaled()
	abandoned, cancel := context.WithCancel(ctx)
	defer cancel()
	arm(cancel)
	first, err := start(abandoned)
	if err == nil || first.CommandID == "" || first.Outcome == identity.CommitOutcomeCommitted || !fired() {
		t.Fatal("the abandoned start did not end inside risk admission with its command", first.Outcome, err)
	}
	if _, delivered := first.Browser(); delivered {
		t.Fatal("an abandoned start delivered a browser credential")
	}
	var commands int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE purpose=$1 AND state='pending' AND lease_until>clock_timestamp()`, oneTapStartOperationID).Scan(&commands); err != nil || commands != 1 || flows() != before {
		t.Fatal("the abandoned start did not leave one pending command and no flow", commands, err)
	}

	// While the lease is live the original key reports the start in progress.
	live, err := start(ctx)
	if _, delivered := live.Browser(); err != nil || live.CommandID != first.CommandID || live.Outcome != identity.CommitOutcomeInProgress || live.RetryAfter <= 0 || delivered || flows() != before {
		t.Fatal("a replay under a live lease did not report the original start in progress, with a wait hint and without effects", live.Outcome, live.RetryAfter, err)
	}

	// After the lease expires the original key resumes the original command;
	// no earlier attempt delivered, so this one owns the browser delivery.
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE purpose=$1 AND state='pending'`, oneTapStartOperationID); err != nil {
		t.Fatal(err)
	}
	resumed, err := start(ctx)
	if _, delivered := resumed.Browser(); err != nil || resumed.CommandID != first.CommandID || resumed.Outcome != identity.CommitOutcomeCommitted || resumed.Replayed || !delivered || flows() != before+1 {
		t.Fatal("a replay after the lease expired did not resume and deliver the original start once", resumed.Outcome, err)
	}

	// Every later replay reports the committed original and delivers nothing.
	again, err := start(ctx)
	if _, delivered := again.Browser(); err != nil || again.CommandID != first.CommandID || again.Outcome != identity.CommitOutcomeCommitted || !again.Replayed || delivered || flows() != before+1 {
		t.Fatal("a replay of the committed start redelivered or changed it", again.Outcome, err)
	}
	if journaled() != commandsBefore+1 {
		t.Fatal("the recovered start journaled another command")
	}
}

// After an abandoned start, replaying the original keyed request is the
// recovery route for anonymous sign-in and signed-in link starts: in progress
// while the lease is live, then the original command resumes and commits once
// and later replays report it without redelivering a browser credential.
func TestOneTapStartRecoversByReplayingTheOriginalKey(t *testing.T) {
	t.Run("signin", func(t *testing.T) {
		ctx, pool, config, counter := oneTapStartIntegrationFixture(t)
		hook, arm, fired := oneTapAbandonAtRisk()
		counter.before = hook
		owner, err := NewOneTapStartService(pool, config)
		if err != nil {
			t.Fatal(err)
		}
		_, request := oneTapStartIntegrationRequest(t, "replay-recovery-signin")
		proveOneTapStartReplayRecovery(t, ctx, pool, arm, fired,
			func(ctx context.Context) (OneTapStartResult, error) { return owner.Start(ctx, request) },
			func() int {
				var n int
				if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM onetap_sessions.preauth_transactions`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			})
	})
	t.Run("link", func(t *testing.T) {
		f := newOneTapLinkCallbackFixture(t)
		hook, arm, fired := oneTapAbandonAtRisk()
		c := f.start
		c.Risk = oneTapStartIntegrationRisk(t, f.pool, &oneTapStartCounterBoundary{before: hook})
		link, err := NewAssertionOneTapLinkStartService(f.pool, oneTapLinkStartConfig(c, f.oneTapLinkSignedIn.completion))
		if err != nil {
			t.Fatal(err)
		}
		request := f.request(t, "replay-recovery-link")
		proveOneTapStartReplayRecovery(t, f.ctx, f.pool, arm, fired,
			func(ctx context.Context) (OneTapStartResult, error) { return link.StartLink(ctx, request) },
			func() int {
				flows, _, _ := oneTapLinkStartCounts(t, f.oneTapLinkSignedIn)
				return flows
			})
	})
}
