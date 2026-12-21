//go:build integration

package postgres

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPublicNotificationProcessing(t *testing.T) {
	ctx, pool := emptyIntentDatabase(t)
	reserveIntentAuditRoles(t, ctx, pool)
	testPublicComposition(t, "public-process-notification")
}

func testNotificationProcessing(t *testing.T, ctx context.Context, pool *pgxpool.Pool, service *EnqueueService, admission EnqueueCommandRequest, first delivery.EnqueueResult, querier *publicReconciliationQuerier, permit *bool) {
	t.Helper()
	config := WorkerConfig{
		Scope: authorization.DecisionContext{PolicyRevision: 1, CorrelationID: "notification-processing", Request: authorization.Request{
			Tenant: authorization.TenantID(admission.Binding.TenantID), Action: "identity.delivery.process",
			Subject:  authorization.Subject{ID: "worker-service", Kind: authorization.SubjectServiceAccount},
			Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "notification-worker"},
		}},
		ProviderConfigVersion: 1, ProviderIdempotencyContract: "ordinary-provider-original-key-v1",
	}
	var sends atomic.Int32
	var original delivery.Attempt
	worker, err := service.NewWorker(config, attemptTestSender(func(ctx context.Context, got delivery.Attempt) (delivery.DeliveryResult, error) {
		sends.Add(1)
		if got.IntentID != original.IntentID || got.Generation != 2 || got.IdempotencyKey != original.IdempotencyKey || got.Body != original.Body || got.Recipient != original.Recipient || !got.ValidUntil.Equal(original.ValidUntil) || got.MessagePurpose != "notification" {
			t.Error("selected send changed original ordinary notice identity")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("selected sender lacks a deadline")
		}
		return delivery.DeliveryResult{State: delivery.StateAccepted, ObservedAt: time.Now().UTC()}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	initial, err := worker.Claim(ctx)
	if err != nil || !initial.Claimed || initial.Attempt.IntentID != first.IntentID {
		t.Fatal("original synthetic notification claim", err)
	}
	original = initial.Attempt
	if _, err := worker.ReleaseLease(ctx, first.IntentID, 1); err != nil {
		t.Fatal(err)
	}
	request := delivery.NotificationRequest{IntentID: first.IntentID, ExpectedGeneration: 1}
	unselected := config
	unselected.ProviderIdempotencyContract = ""
	unselectedWorker, err := service.NewWorker(unselected, attemptTestSender(func(context.Context, delivery.Attempt) (delivery.DeliveryResult, error) {
		t.Error("unselected worker invoked Sender")
		return delivery.DeliveryResult{}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := unselectedWorker.ProcessNotification(ctx, request); !errors.Is(err, delivery.ErrForbidden) || out.Claimed {
		t.Fatal("worker without original selected contract acquired notification", err)
	}
	if out, err := worker.ProcessNotification(ctx, request); !errors.Is(err, delivery.ErrConflict) || out.Claimed || sends.Load() != 0 {
		t.Fatal("unknown effect entered ordinary notification processing", err)
	}
	var unchanged bool
	if err := pool.QueryRow(ctx, `SELECT i.state='outcome-unknown' AND i.status_version=3 AND p.generation=1 AND p.next_attempt_at IS NULL AND p.lease_owner IS NULL FROM identity.delivery_intents i JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id) WHERE i.effect_id=$1`, string(first.IntentID)).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("rejected unknown effect changed durable invocation authority", err)
	}
	querier.call = func(context.Context, delivery.OutcomeQuery) (delivery.OutcomeObservation, error) {
		return delivery.OutcomeObservation{State: delivery.StateTransientFailure, ObservedAt: time.Now().UTC(), RetryAfter: time.Second}, nil
	}
	result, err := service.Reconcile(ctx, notificationQueryRequest(t, admission, first.IntentID, 3, 0))
	if err != nil || !result.Retryable || result.State != delivery.StateRetryWait {
		t.Fatal("notification did not reach selected retry-wait", err)
	}
	// Retain the immutable schedule while seeding a later unknown state in this
	// disposable ordinary notice fixture. A checkpoint alone is not admission.
	if _, err := pool.Exec(ctx, `UPDATE identity.delivery_intents SET state='outcome-unknown' WHERE effect_id=$1`, string(first.IntentID)); err != nil {
		t.Fatal(err)
	}
	if out, err := worker.ProcessNotification(ctx, request); !errors.Is(err, delivery.ErrConflict) || out.Claimed || sends.Load() != 0 {
		t.Fatal("retained checkpoint admitted a non-retry-wait notification", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE identity.delivery_intents SET state='retry-wait' WHERE effect_id=$1`, string(first.IntentID)); err != nil {
		t.Fatal(err)
	}
	if out, err := worker.ProcessNotification(ctx, request); err != nil || out.Claimed || sends.Load() != 0 {
		t.Fatal("selected processing bypassed retained schedule", err)
	}
	*permit = false
	if out, err := worker.ProcessNotification(ctx, request); !errors.Is(err, delivery.ErrForbidden) || out.Claimed {
		t.Fatal("denied worker acquired selected work", err)
	}
	*permit = true
	var due time.Time
	if err := pool.QueryRow(ctx, `SELECT retry_not_before FROM identity.delivery_reconciliation_checkpoints WHERE effect_id=$1 AND generation=1 AND retry_not_before IS NOT NULL`, string(first.IntentID)).Scan(&due); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(max(time.Until(due)+10*time.Millisecond, time.Millisecond))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if out, err := worker.ProcessOne(ctx); err != nil || out.Claimed || sends.Load() != 0 {
		t.Fatal("ordinary processing dispatched selected retry", err)
	}
	start := make(chan struct{})
	var group sync.WaitGroup
	var results [2]delivery.ProcessResult
	var failures [2]error
	for index := range results {
		group.Go(func() { <-start; results[index], failures[index] = worker.ProcessNotification(ctx, request) })
	}
	close(start)
	group.Wait()
	winners := 0
	for index, result := range results {
		if result.Claimed {
			winners++
			if failures[index] != nil || result.Completion.State != delivery.StateAccepted || result.Completion.Commit != delivery.CommitCommitted {
				t.Fatal("selected invocation was not durably completed", failures[index])
			}
		} else if !errors.Is(failures[index], delivery.ErrConflict) {
			t.Fatal("losing selection did not fail closed", failures[index])
		}
	}
	if winners != 1 || sends.Load() != 1 {
		t.Fatal("concurrent selected processing duplicated invocation")
	}
	if out, err := worker.ProcessNotification(ctx, request); !errors.Is(err, delivery.ErrConflict) || out.Claimed || sends.Load() != 1 {
		t.Fatal("stale selection dispatched a second notification", err)
	}
	if err := pool.QueryRow(ctx, `SELECT i.state='submitted' AND p.generation=2 AND p.lease_owner IS NULL AND h.outcome=$2 FROM identity.delivery_intents i JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id) JOIN identity.delivery_attempt_history h ON h.deployment=p.deployment AND h.tenant_id=p.tenant_id AND h.effect_id=p.effect_id AND h.generation=p.generation WHERE i.effect_id=$1`, string(first.IntentID), int64(delivery.StateAccepted)).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("selected completion did not retain native generation history", err)
	}
}
