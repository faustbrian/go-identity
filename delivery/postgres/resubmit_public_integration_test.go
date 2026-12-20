//go:build integration

package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/jackc/pgx/v5/pgxpool"
)

type publicResubmitter interface {
	Resubmit(context.Context, delivery.IntentID, uint32) (delivery.ClaimResult, error)
}

func testPublicResubmission(t *testing.T, ctx context.Context, pool *pgxpool.Pool, owner *EnqueueService, admission EnqueueCommandRequest, first delivery.EnqueueResult, permit *bool, fullQueue bool) {
	t.Helper()
	config := WorkerConfig{
		Scope:                       authorization.DecisionContext{PolicyRevision: 1, CorrelationID: "resubmit-correlation", Request: authorization.Request{Tenant: authorization.TenantID(admission.Binding.TenantID), Action: "identity.delivery.process", Subject: authorization.Subject{ID: "worker-service", Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "resubmit-worker"}}},
		ProviderConfigVersion:       1,
		ProviderIdempotencyContract: "test-provider-original-key-v1",
	}
	sender := attemptTestSender(func(context.Context, delivery.Attempt) (delivery.DeliveryResult, error) {
		t.Error("manual resubmission invoked Sender")
		return delivery.DeliveryResult{}, nil
	})
	worker, err := owner.NewWorker(config, sender)
	if err != nil {
		t.Fatal(err)
	}
	var resubmitter publicResubmitter = worker
	if fullQueue {
		queue, err := owner.NewQueue(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.ValidateComposition(owner.policies.profiles[1]); err != nil {
			t.Fatal(err)
		}
		resubmitter = queue
	}
	claim, err := worker.Claim(ctx)
	if err != nil || !claim.Claimed || claim.Attempt.IntentID != first.IntentID {
		t.Fatal("initial pinned claim", err)
	}
	if _, err := worker.ReleaseLease(ctx, first.IntentID, claim.Attempt.Generation); err != nil {
		t.Fatal(err)
	}
	if next, err := worker.Claim(ctx); err != nil || next.Claimed {
		t.Fatal("ordinary claim resubmitted unknown effect", err)
	}
	*permit = false
	if out, err := resubmitter.Resubmit(ctx, first.IntentID, 1); !errors.Is(err, delivery.ErrForbidden) || out.Claimed {
		t.Fatal("denied resubmission acquired invocation", err)
	}
	*permit = true
	for _, variant := range []string{"unpinned", "changed-contract", "provider", "tenant"} {
		foreign := config
		foreign.Scope = config.Scope.Clone()
		switch variant {
		case "unpinned":
			foreign.ProviderIdempotencyContract = ""
		case "changed-contract":
			foreign.ProviderIdempotencyContract = "other-contract-v1"
		case "provider":
			foreign.ProviderConfigVersion = 2
		case "tenant":
			foreign.Scope.Request.Tenant = "foreign-tenant"
		}
		other, err := owner.NewWorker(foreign, sender)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := other.Resubmit(ctx, first.IntentID, 1); err == nil || out.Claimed {
			t.Fatal("foreign "+variant+" acquired resubmission", err)
		}
	}
	ready := func(intent delivery.IntentID, generation uint32) {
		t.Helper()
		if out, err := resubmitter.Resubmit(ctx, intent, generation); err != nil || out.Claimed {
			t.Fatal("resubmission did not retain a separate bounded schedule", err)
		}
		var bounded bool
		if err := pool.QueryRow(ctx, `SELECT p.next_attempt_at IS NOT NULL AND p.next_attempt_at<i.expires_at AND p.generation=$2 AND i.state='outcome-unknown' FROM identity.delivery_intents i JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id) WHERE effect_id=$1`, string(intent), int64(generation)).Scan(&bounded); err != nil || !bounded {
			t.Fatal("unknown resubmission schedule missing or unbounded", err)
		}
		// Advance only this disposable fixture's due instant, never message or
		// lease expiry, generation, payload, retained policy or provider identity.
		if _, err := pool.Exec(ctx, `UPDATE identity.delivery_processing SET next_attempt_at=clock_timestamp()-INTERVAL '1 second' WHERE effect_id=$1`, string(intent)); err != nil {
			t.Fatal(err)
		}
	}
	ready(first.IntentID, 1)
	if _, err := pool.Exec(ctx, `CREATE FUNCTION audit.fail_resubmit_test() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='identity.delivery.attempt' THEN RAISE EXCEPTION 'synthetic audit failure' USING ERRCODE='23514'; END IF; RETURN NEW; END $$; CREATE TRIGGER fail_resubmit_test BEFORE INSERT ON audit.records FOR EACH ROW EXECUTE FUNCTION audit.fail_resubmit_test()`); err != nil {
		t.Fatal(err)
	}
	if out, err := resubmitter.Resubmit(ctx, first.IntentID, 1); !errors.Is(err, delivery.ErrUnavailable) || out.Claimed {
		t.Fatal("resubmission omitted protected audit", err)
	}
	var rolledBack bool
	if err := pool.QueryRow(ctx, `SELECT i.state='outcome-unknown' AND i.status_version=3 AND p.generation=1 AND p.lease_owner IS NULL AND (SELECT count(*) FROM identity.delivery_attempt_history)=1 FROM identity.delivery_intents i JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id) WHERE effect_id=$1`, string(first.IntentID)).Scan(&rolledBack); err != nil || !rolledBack {
		t.Fatal("resubmission audit failure changed original ownership", err)
	}
	if _, err := pool.Exec(ctx, `DROP TRIGGER fail_resubmit_test ON audit.records; DROP FUNCTION audit.fail_resubmit_test()`); err != nil {
		t.Fatal(err)
	}
	// An interrupted worker can be reconstructed without changing its retained
	// contract, original payload, expiry or provider idempotency identity.
	restarted, err := owner.NewWorker(config, sender)
	if err != nil {
		t.Fatal(err)
	}
	if !fullQueue {
		resubmitter = restarted
	}
	start := make(chan struct{})
	var group sync.WaitGroup
	var claims [2]delivery.ClaimResult
	var failures [2]error
	for index := range claims {
		group.Go(func() { <-start; claims[index], failures[index] = resubmitter.Resubmit(ctx, first.IntentID, 1) })
	}
	close(start)
	group.Wait()
	claimed := 0
	var retry delivery.ClaimResult
	for index, out := range claims {
		if out.Claimed {
			claimed++
			retry = out
		} else if !errors.Is(failures[index], delivery.ErrConflict) {
			t.Fatal("competing resubmission", failures[index])
		}
	}
	if claimed != 1 || retry.Attempt.Generation != 2 || retry.Attempt.IdempotencyKey != claim.Attempt.IdempotencyKey || retry.Attempt.Body != claim.Attempt.Body || retry.Attempt.Recipient != claim.Attempt.Recipient || !retry.Attempt.ValidUntil.Equal(claim.Attempt.ValidUntil) {
		t.Fatal("resubmission changed original effect or admitted twice")
	}
	if _, err := resubmitter.Resubmit(ctx, first.IntentID, 1); !errors.Is(err, delivery.ErrConflict) {
		t.Fatal("stale resubmission admitted", err)
	}
	if _, err := worker.Complete(ctx, delivery.CompleteRequest{TenantID: claim.Attempt.TenantID, IntentID: first.IntentID, WorkerID: "resubmit-worker", Generation: 1, Invoked: true, Result: delivery.DeliveryResult{State: delivery.StateDelivered, ObservedAt: time.Now().UTC()}}); !errors.Is(err, delivery.ErrConflict) {
		t.Fatal("old invocation overwrote replacement", err)
	}
	if _, err := restarted.Complete(ctx, delivery.CompleteRequest{TenantID: claim.Attempt.TenantID, IntentID: first.IntentID, WorkerID: "resubmit-worker", Generation: 2, Invoked: true, Result: delivery.DeliveryResult{State: delivery.StateDelivered, ObservedAt: time.Now().UTC()}}); err != nil {
		t.Fatal("resubmission completion", err)
	}
	if _, err := resubmitter.Resubmit(ctx, first.IntentID, 2); !errors.Is(err, delivery.ErrConflict) {
		t.Fatal("terminal effect resubmitted", err)
	}
	var history, events int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM identity.delivery_attempt_history WHERE effect_id=$1`, string(first.IntentID)).Scan(&history); err != nil || history != 2 {
		t.Fatal("resubmission lost bounded durable attempt history", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE action='identity.delivery.attempt'`).Scan(&events); err != nil || events != 2 {
		t.Fatal("resubmission did not atomically audit each invocation", err)
	}
	for _, scenario := range []string{"no-invocation", "cancelled", "exhausted", "unpinned-first"} {
		t.Run(scenario, func(t *testing.T) {
			r := admission
			r.Binding.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			r.IdempotencyKey = "resubmit-" + scenario
			queued, err := owner.Enqueue(ctx, r)
			if err != nil {
				t.Fatal(err)
			}
			initialWorker := worker
			if scenario == "unpinned-first" {
				unpinned := config
				unpinned.ProviderIdempotencyContract = ""
				initialWorker, err = owner.NewWorker(unpinned, sender)
				if err != nil {
					t.Fatal(err)
				}
			}
			initial, err := initialWorker.Claim(ctx)
			if err != nil || !initial.Claimed || initial.Attempt.IntentID != queued.IntentID {
				t.Fatal("scenario claim", err)
			}
			if _, err := resubmitter.Resubmit(ctx, queued.IntentID, 1); !errors.Is(err, delivery.ErrConflict) {
				t.Fatal("live invocation resubmitted", err)
			}
			if _, err := initialWorker.ReleaseLease(ctx, queued.IntentID, 1); err != nil {
				t.Fatal(err)
			}
			if scenario == "unpinned-first" {
				if out, err := resubmitter.Resubmit(ctx, queued.IntentID, 1); !errors.Is(err, delivery.ErrConflict) || out.Claimed {
					t.Fatal("late idempotency contract reinterpreted original invocation", err)
				}
				return
			}
			if scenario == "cancelled" {
				if _, err := pool.Exec(ctx, `UPDATE identity.delivery_processing SET cancel_requested=true WHERE effect_id=$1`, string(queued.IntentID)); err != nil {
					t.Fatal(err)
				}
				if _, err := resubmitter.Resubmit(ctx, queued.IntentID, 1); !errors.Is(err, delivery.ErrConflict) {
					t.Fatal("cancelled uncertainty resubmitted", err)
				}
				return
			}
			limit := uint32(owner.policies.profiles[1].Attempts)
			for generation := uint32(2); generation <= limit; generation++ {
				ready(queued.IntentID, generation-1)
				next, err := resubmitter.Resubmit(ctx, queued.IntentID, generation-1)
				if err != nil || !next.Claimed || next.Attempt.Generation != generation {
					t.Fatal("bounded unknown resubmission", err)
				}
				if scenario == "no-invocation" {
					result, err := worker.Complete(ctx, delivery.CompleteRequest{TenantID: next.Attempt.TenantID, IntentID: queued.IntentID, WorkerID: "resubmit-worker", Generation: generation})
					if err != nil || result.State != delivery.StateOutcomeUnknown {
						t.Fatal("no replacement invocation fabricated original failure", err)
					}
				} else if _, err := worker.ReleaseLease(ctx, queued.IntentID, generation); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := resubmitter.Resubmit(ctx, queued.IntentID, limit); !errors.Is(err, delivery.ErrConflict) {
				t.Fatal("resubmission bypassed attempt ceiling", err)
			}
			var uncertain bool
			if err := pool.QueryRow(ctx, `SELECT i.state='outcome-unknown' AND i.ciphertext IS NOT NULL AND p.generation=$2 AND p.next_attempt_at IS NULL FROM identity.delivery_intents i JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id) WHERE effect_id=$1`, string(queued.IntentID), int64(limit)).Scan(&uncertain); err != nil || !uncertain {
				t.Fatal("exhaustion fabricated provider non-success", err)
			}
		})
	}

}
