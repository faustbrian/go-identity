//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The selected fixture is a static ordinary notification. Claim and explicit
// resubmission are observed without invoking any Sender or external provider.
func testNotificationReconciliationRetry(t *testing.T, ctx context.Context, pool *pgxpool.Pool, owned *database.Pool, service *EnqueueService, config EnqueueConfig, policy authorization.Service, templates []delivery.Template, enqueue EnqueueCommandRequest, first delivery.EnqueueResult, querier *publicReconciliationQuerier, permit *bool) {
	t.Helper()
	workerConfig := WorkerConfig{
		Scope:                 authorization.DecisionContext{PolicyRevision: 1, CorrelationID: "notification-worker-correlation", Request: authorization.Request{Tenant: authorization.TenantID(enqueue.Binding.TenantID), Action: "identity.delivery.process", Subject: authorization.Subject{ID: "worker-service", Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "notification-worker"}}},
		ProviderConfigVersion: 1, ProviderIdempotencyContract: "ordinary-provider-original-key-v1",
	}
	sender := attemptTestSender(func(context.Context, delivery.Attempt) (delivery.DeliveryResult, error) {
		t.Error("notification test invoked Sender")
		return delivery.DeliveryResult{}, delivery.ErrUnavailable
	})
	worker, err := service.NewWorker(workerConfig, sender)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := worker.Claim(ctx)
	if err != nil || !claim.Claimed || claim.Attempt.IntentID != first.IntentID || claim.Attempt.MessagePurpose != "notification" {
		t.Fatal("original ordinary notification claim failed", err)
	}
	if _, err := worker.ReleaseLease(ctx, first.IntentID, claim.Attempt.Generation); err != nil {
		t.Fatal("conservative original release failed", err)
	}
	profileDigest := attemptProfileDigest(config.Policies[1], config.Timeout, workerConfig.ProviderIdempotencyContract)
	assertNotificationPointPlan(t, ctx, pool, notificationRetrySnapshotSQL, []any{"test", string(enqueue.Binding.TenantID), string(first.IntentID), int64(1), "notice", int64(1), "1", "1", profileDigest[:]})
	request := notificationQueryRequest(t, enqueue, first.IntentID, 3, 0)
	calls := 0
	var queryError error
	observation := delivery.OutcomeObservation{State: delivery.StateOutcomeUnknown}
	querier.call = func(_ context.Context, in delivery.OutcomeQuery) (delivery.OutcomeObservation, error) {
		calls++
		if in.ProviderIdempotencyKey != string(first.IntentID) || in.IntentID != first.IntentID || in.Generation != 1 || in.Checkpoint != "" {
			t.Error("notification query lost original identity")
		}
		observation.ObservedAt = time.Now().UTC()
		return observation, queryError
	}
	*permit = false
	if _, err := service.Reconcile(ctx, request); !errors.Is(err, delivery.ErrForbidden) || calls != 0 {
		t.Fatal("denied notification query was invoked", err)
	}
	*permit = true
	queryError = delivery.ErrUnavailable
	if _, err := service.Reconcile(ctx, request); !errors.Is(err, delivery.ErrUnavailable) {
		t.Fatal("provider outage fabricated retry evidence", err)
	}
	queryError = nil
	unknown, err := service.Reconcile(ctx, request)
	if err != nil || unknown.State != delivery.StateOutcomeUnknown || unknown.Retryable || unknown.Checkpoint != "" || calls != 2 {
		t.Fatal("unknown observation admitted retry", err)
	}
	request = notificationQueryRequest(t, enqueue, first.IntentID, 4, 1)
	observation.State, observation.RetryAfter = delivery.StateTransientFailure, 2*time.Second
	retry, err := service.Reconcile(ctx, request)
	if err != nil || retry.State != delivery.StateRetryWait || !retry.Retryable || retry.Checkpoint != "" || calls != 3 {
		t.Fatal("authoritative no-success failed to settle retry-wait", err)
	}
	var due time.Time
	var preserved bool
	if err := pool.QueryRow(ctx, `SELECT r.retry_not_before,i.state='retry-wait' AND i.status_version=5 AND i.ciphertext IS NOT NULL AND i.payload_erased_at IS NULL AND p.generation=1 AND p.next_attempt_at IS NULL AND p.lease_owner IS NULL AND r.retry_not_before<i.expires_at AND q.query_state=13 AND q.retry_after_ns=2000000000 AND c.result_state=9 AND h.outcome=8 FROM identity.delivery_intents i JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id) JOIN identity.delivery_reconciliation_checkpoints r ON r.deployment=p.deployment AND r.tenant_id=p.tenant_id AND r.effect_id=p.effect_id AND r.generation=p.generation JOIN identity.delivery_reconciliation_commands c ON c.deployment=r.deployment AND c.tenant_id=r.tenant_id AND c.provider=r.provider AND c.event_digest=r.event_digest JOIN identity.delivery_reconciliation_queries q ON q.deployment=c.deployment AND q.tenant_id=c.tenant_id AND q.command_id=c.command_id JOIN identity.delivery_attempt_history h ON h.deployment=p.deployment AND h.tenant_id=p.tenant_id AND h.effect_id=p.effect_id AND h.generation=p.generation WHERE i.effect_id=$1 AND r.step=2`, string(first.IntentID)).Scan(&due, &preserved); err != nil || !preserved {
		t.Fatal("notification result did not preserve original authority and separate schedule", err)
	}
	if !due.After(observation.ObservedAt.Add(time.Second)) {
		t.Fatal("notification schedule dropped the provider delay")
	}
	assertNotificationPointPlan(t, ctx, pool, notificationResubmitSQL, []any{"test", string(enqueue.Binding.TenantID), string(first.IntentID), "1", "1", int64(1)})
	assertNotificationPointPlan(t, ctx, pool, notificationRetryMarkerSQL, []any{"test", string(enqueue.Binding.TenantID), string(first.IntentID), int64(1)})
	commandID, _ := base64.RawURLEncoding.DecodeString(string(request.Binding.CommandID))
	assertNotificationPointPlan(t, ctx, pool, reconciliationResultSQL, []any{"test", string(enqueue.Binding.TenantID), commandID, string(first.IntentID), string(enqueue.Binding.UserID)})
	assertNotificationReceiptMonotonicity(t, ctx, pool, service.reconciliation.native.store, enqueue, first.IntentID, due)
	restarted, err := NewEnqueueService(ctx, owned, config, service.reconciliation.codec.service, policy, templates)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := restarted.Reconcile(ctx, request); err != nil || replay != retry || calls != 3 {
		t.Fatal("retry-wait replay redrew or queried", err)
	}
	worker, err = restarted.NewWorker(workerConfig, sender)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := worker.Claim(ctx); err != nil || claimed.Claimed {
		t.Fatal("ordinary claim admitted explicitly scheduled retry", err)
	}
	wrong := workerConfig
	wrong.ProviderIdempotencyContract = "different-provider-contract"
	wrongWorker, err := restarted.NewWorker(wrong, sender)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := wrongWorker.Resubmit(ctx, first.IntentID, 1); err == nil || claimed.Claimed {
		t.Fatal("changed provider contract acquired retry", err)
	}
	if time.Until(due) <= 0 {
		t.Fatal("test did not inspect the reconciled schedule before due")
	}
	if claimed, err := worker.Resubmit(ctx, first.IntentID, 1); err != nil || claimed.Claimed {
		t.Fatal("explicit retry ignored the recorded schedule", err)
	}
	timer := time.NewTimer(max(time.Until(due)+10*time.Millisecond, time.Millisecond))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("notification schedule wait cancelled", ctx.Err())
	}
	if claimed, err := worker.Claim(ctx); err != nil || claimed.Claimed {
		t.Fatal("ordinary claim dispatched due reconciliation work", err)
	}
	legacy := config
	legacyLookup := *config.Reconciliation
	legacyLookup.Providers = append([]ReconciliationProvider(nil), legacyLookup.Providers...)
	legacyLookup.Providers[0].NotificationRetry = nil
	legacy.Reconciliation = &legacyLookup
	legacyOwner, err := NewEnqueueService(ctx, owned, legacy, service.reconciliation.codec.service, policy, templates)
	if err != nil {
		t.Fatal(err)
	}
	legacyWorker, err := legacyOwner.NewWorker(workerConfig, sender)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := legacyWorker.Claim(ctx); err != nil || claimed.Claimed {
		t.Fatal("unselected ordinary worker dispatched reconciliation work", err)
	}
	if claimed, err := legacyWorker.Resubmit(ctx, first.IntentID, 1); !errors.Is(err, delivery.ErrConflict) || claimed.Claimed {
		t.Fatal("unselected explicit retry admitted selected wait", err)
	}
	resent, err := worker.Resubmit(ctx, first.IntentID, 1)
	if err != nil || !resent.Claimed || resent.Attempt.Generation != 2 || resent.Attempt.IdempotencyKey != claim.Attempt.IdempotencyKey || resent.Attempt.Recipient != claim.Attempt.Recipient || resent.Attempt.Body != claim.Attempt.Body || !resent.Attempt.ValidUntil.Equal(claim.Attempt.ValidUntil) || resent.Attempt.MessagePurpose != claim.Attempt.MessagePurpose {
		t.Fatal("explicit retry did not retain original notification", err)
	}
	if _, err := worker.Resubmit(ctx, first.IntentID, 1); !errors.Is(err, delivery.ErrConflict) {
		t.Fatal("stale notification generation acquired another claim", err)
	}
	if _, err := worker.ReleaseLease(ctx, first.IntentID, 2); err != nil {
		t.Fatal("release synthetic claim", err)
	}
	if replay, err := restarted.Reconcile(ctx, request); err != nil || replay != retry || calls != 3 {
		t.Fatal("original result changed after generation advance", err)
	}

	// An otherwise identical ordinary notification whose first attempt did not
	// freeze the selected contract cannot be converted to retry-wait.
	for _, variant := range []string{"unpinned", "nonselected-purpose", "too-short", "expired-payload", "cancel-pending", "ordinary-cancel", "cancel-retry"} {
		t.Run(variant, func(t *testing.T) {
			admission := enqueue
			admission.Binding.CommandID, _ = identity.NewCommandID()
			admission.IdempotencyKey = "notice-denial-" + variant
			if variant == "nonselected-purpose" {
				admission.Message.Purpose = "announcement"
			}
			if variant == "too-short" || variant == "expired-payload" {
				admission.ExpiresAt = time.Now().UTC().Truncate(time.Microsecond).Add(1500 * time.Millisecond)
			}
			queued, err := restarted.Enqueue(ctx, admission)
			if err != nil {
				t.Fatal(err)
			}
			initialWorker := worker
			if variant == "unpinned" || variant == "ordinary-cancel" {
				unpinned := workerConfig
				unpinned.ProviderIdempotencyContract = ""
				initialWorker, err = restarted.NewWorker(unpinned, sender)
				if err != nil {
					t.Fatal(err)
				}
			}
			initial, err := initialWorker.Claim(ctx)
			if err != nil || !initial.Claimed || initial.Attempt.IntentID != queued.IntentID {
				t.Fatal("denial fixture claim", err)
			}
			if _, err := initialWorker.ReleaseLease(ctx, queued.IntentID, 1); err != nil {
				t.Fatal("denial fixture release", err)
			}
			version := uint64(3)
			if variant == "expired-payload" {
				timer := time.NewTimer(max(time.Until(admission.ExpiresAt)+10*time.Millisecond, time.Millisecond))
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				if out, err := worker.Claim(ctx); err != nil || out.Claimed {
					t.Fatal("expiry sweep admitted unrelated work", err)
				}
				var erased bool
				if err := pool.QueryRow(ctx, `SELECT ciphertext IS NULL AND payload_erased_at IS NOT NULL AND state='outcome-unknown' FROM identity.delivery_intents WHERE effect_id=$1`, string(queued.IntentID)).Scan(&erased); err != nil || !erased {
					t.Fatal("expired unknown notification did not preserve uncertainty and erase custody", err)
				}
				version++
			}
			querier.call = func(_ context.Context, q delivery.OutcomeQuery) (delivery.OutcomeObservation, error) {
				if q.IntentID != queued.IntentID || q.Generation != 1 {
					t.Error("denial queried a different notification")
				}
				return delivery.OutcomeObservation{State: delivery.StateTransientFailure, ObservedAt: time.Now().UTC(), RetryAfter: 2 * time.Second}, nil
			}
			if variant == "cancel-retry" {
				result, err := restarted.Reconcile(ctx, notificationQueryRequest(t, admission, queued.IntentID, version, 0))
				if err != nil || !result.Retryable || result.State != delivery.StateRetryWait {
					t.Fatal("notification did not reach explicit retry-wait", err)
				}
				version++
			}
			if variant == "cancel-pending" || variant == "ordinary-cancel" || variant == "cancel-retry" {
				assertNotificationPointPlan(t, ctx, pool, cancellationTargetSQL, []any{"test", string(admission.Binding.TenantID), string(queued.IntentID), string(admission.Binding.UserID)})
				binding := admission.Binding
				binding.CommandID, _ = identity.NewCommandID()
				op := CancelOperation()
				binding.RecordID, binding.OperationID, binding.SchemaID, binding.SchemaVersion = string(queued.IntentID), op.OperationID, op.SchemaID, op.SchemaVersion
				caller := admission.ActorScope.Clone()
				caller.Request.Action = authorization.Action(op.OperationID)
				out, err := restarted.Cancel(ctx, CancelCommandRequest{Binding: binding, ActorScope: caller, ExpectedStatusVersion: version, Request: delivery.CancelRequest{TenantID: delivery.TenantID(binding.TenantID), IntentID: queued.IntentID, ExpectedGeneration: 1, Reason: "ordinary cancellation"}})
				want := delivery.StateOutcomeUnknown
				if variant == "cancel-retry" {
					want = delivery.StateCancelled
				}
				if err != nil || out.State != want || !out.LocalCancelled || out.RemoteCancellationConfirmed {
					t.Fatal("cancellation did not fence the unknown notification", err)
				}
				version++
			}
			if variant == "cancel-retry" {
				var stopped bool
				if err := pool.QueryRow(ctx, `SELECT i.state='cancelled' AND i.status_version=$2 AND i.ciphertext IS NULL AND p.cancel_requested AND p.next_attempt_at IS NULL AND EXISTS(SELECT 1 FROM identity.delivery_reconciliation_checkpoints WHERE effect_id=$1 AND retry_not_before IS NOT NULL) FROM identity.delivery_intents i JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id) WHERE i.effect_id=$1`, string(queued.IntentID), int64(version)).Scan(&stopped); err != nil || !stopped {
					t.Fatal("cancelled notification retained sendable custody or lost evidence", err)
				}
				if out, err := worker.Resubmit(ctx, queued.IntentID, 1); !errors.Is(err, delivery.ErrConflict) || out.Claimed {
					t.Fatal("cancelled reconciled notification acquired invocation", err)
				}
				return
			}
			denied := notificationQueryRequest(t, admission, queued.IntentID, version, 0)
			if result, err := restarted.Reconcile(ctx, denied); err == nil || result.Retryable {
				t.Fatal("unsupported notification retry admitted", err)
			}
			var unchanged bool
			if err := pool.QueryRow(ctx, `SELECT state='outcome-unknown' AND status_version=$2 AND NOT EXISTS(SELECT 1 FROM identity.delivery_reconciliation_checkpoints WHERE effect_id=$1) FROM identity.delivery_intents WHERE effect_id=$1`, string(queued.IntentID), int64(version)).Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("denied notification acquired a durable retry checkpoint", err)
			}
		})
	}
}

// Test the borrowed receipt phase with normalized synthetic evidence. No
// receipt callback, authentication endpoint, or provider is invoked; both
// updates are rolled back in this disposable database.
func assertNotificationReceiptMonotonicity(t *testing.T, ctx context.Context, pool *pgxpool.Pool, store *receiptStore, enqueue EnqueueCommandRequest, intent delivery.IntentID, due time.Time) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackAttempt(tx)
	sql := cancellationSQL{scan: func(ctx context.Context, statement string, args []any, dst ...any) error {
		return tx.QueryRow(ctx, statement, args...).Scan(dst...)
	}, exec: func(ctx context.Context, statement string, args ...any) error {
		_, err := tx.Exec(ctx, statement, args...)
		return err
	}}
	unknown := delivery.ReceiptRecordRequest{TenantID: delivery.TenantID(enqueue.Binding.TenantID), IntentID: intent, Provider: "test-provider", Generation: 1, ProviderEventID: "ordinary-later-unknown", Status: delivery.StateOutcomeUnknown, ObservedAt: time.Now().UTC(), IdempotencyKey: "ordinary-unknown-receipt-key"}
	result, err := store.recordIn(ctx, sql, unknown, userTarget(string(enqueue.Binding.UserID)))
	if err != nil || result.State != delivery.StateRetryWait || result.Advanced {
		t.Fatal("later unknown evidence erased settled no-success", err)
	}
	var stillDue time.Time
	var ordinaryExcluded bool
	if err := tx.QueryRow(ctx, `SELECT r.retry_not_before,i.state='retry-wait' AND p.next_attempt_at IS NULL FROM identity.delivery_intents i JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id) JOIN identity.delivery_reconciliation_checkpoints r USING(deployment,tenant_id,effect_id,generation) WHERE i.effect_id=$1 AND r.retry_not_before IS NOT NULL`, string(intent)).Scan(&stillDue, &ordinaryExcluded); err != nil || !stillDue.Equal(due) || !ordinaryExcluded {
		t.Fatal("later unknown receipt changed retry authority", err)
	}
	definitive := unknown
	definitive.ProviderEventID, definitive.Status, definitive.ObservedAt = "ordinary-later-confirmed", delivery.StateDelivered, time.Now().UTC()
	result, err = store.recordIn(ctx, sql, definitive, userTarget(string(enqueue.Binding.UserID)))
	if err != nil || result.State != delivery.StateDelivered || !result.Advanced {
		t.Fatal("definitive receipt could not settle the original effect", err)
	}
}

func notificationQueryRequest(t *testing.T, enqueue EnqueueCommandRequest, intent delivery.IntentID, version, step uint64) ReconcileCommandRequest {
	t.Helper()
	binding := enqueue.Binding
	var err error
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := ReconcileOperation()
	binding.RecordID, binding.OperationID, binding.SchemaID, binding.SchemaVersion = string(intent), op.OperationID, op.SchemaID, op.SchemaVersion
	binding.ActorKind, binding.ActorID = authorization.SubjectServiceAccount, "query-service"
	caller := enqueue.ActorScope.Clone()
	caller.Request.Action, caller.Request.Subject.Kind, caller.Request.Subject.ID = authorization.Action(op.OperationID), binding.ActorKind, authorization.SubjectID(binding.ActorID)
	return ReconcileCommandRequest{Binding: binding, ActorScope: caller, ExpectedStatusVersion: version, ExpectedStep: step, Generation: 1}
}

func assertNotificationPointPlan(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, args []any) {
	t.Helper()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	description, err := conn.Conn().Prepare(ctx, "", query)
	if err != nil {
		t.Fatal("describe notification query", err)
	}
	bindings := new(pgx.ExtendedQueryBuilder)
	if err := bindings.Build(conn.Conn().TypeMap(), description, args); err != nil {
		t.Fatal("bind notification query", err)
	}
	tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
	plan, _ := explainQueuedPayloadPlan(t, ctx, tx, query, description, bindings)
	rollbackQueuedPayloadPlanSample(t, tx)
	blocks := plan.Plan.SharedHitBlocks + plan.Plan.SharedReadBlocks
	if plan.Plan.ActualRows != 1 || plan.Plan.ActualLoops != 1 || blocks > 32 {
		t.Fatal("notification point lookup exceeded focused fixture bound", blocks)
	}
	t.Logf("exact SQL=%s; param OIDs=%v; formats=%v; actual rows %.0f; shared blocks %.0f; ordinary fixture only", query, description.ParamOIDs, bindings.ParamFormats, plan.Plan.ActualRows, blocks)
}
