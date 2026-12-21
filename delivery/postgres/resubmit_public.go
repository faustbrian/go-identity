package postgres

import (
	"context"

	"github.com/faustbrian/go-identity/delivery"
)

// Resubmit explicitly acquires a new committed invocation for the exact unknown
// or selected reconciled retry-wait generation, only under the provider
// idempotency contract pinned before its first attempt. It never invokes Sender.
// The new claim preserves the original
// provider key, payload, expiry and retry ceiling, and advances generation once.
// Unknown effects durably schedule their first retained full-jitter delay and
// return Claimed=false. Reconciled retry-wait has an existing checkpoint schedule.
// Calls return no claim until due; they never redraw or
// shorten that delay. Current worker policy is checked before and after claiming. Live ownership,
// cancellation, terminal state, expiry, exhaustion, stale generation and a
// changed/unselected contract fail closed. An uncertain commit returns no claim:
// reconcile the original intent instead of blindly calling Send or retrying.
// As with Claim, do not invoke beyond the acknowledged lease deadline. The
// caller owns invocation and must Complete the returned exact generation.
func (w *Worker) Resubmit(ctx context.Context, intent delivery.IntentID, generation uint32) (delivery.ClaimResult, error) {
	if w == nil || w.queue == nil {
		return delivery.ClaimResult{}, delivery.ErrInvalidInput
	}
	return w.queue.resubmit(ctx, intent, generation)
}

// Resubmit exposes the same explicit pinned recovery profile as Worker.Resubmit;
// it does not change delivery.Queue or ordinary Service.ProcessOne scheduling.
func (q *Queue) Resubmit(ctx context.Context, intent delivery.IntentID, generation uint32) (delivery.ClaimResult, error) {
	if q == nil || q.worker == nil {
		return delivery.ClaimResult{}, delivery.ErrInvalidInput
	}
	return q.worker.resubmit(ctx, intent, generation)
}

func (q *workerQueue) resubmit(ctx context.Context, intent delivery.IntentID, generation uint32) (delivery.ClaimResult, error) {
	return q.resubmitSelected(ctx, intent, generation, resubmitExistingProfile)
}

func (q *workerQueue) resubmitSelected(ctx context.Context, intent delivery.IntentID, generation uint32, selection resubmissionSelection) (delivery.ClaimResult, error) {
	work, stop, fence, err := q.leaseContext(ctx, intent, generation)
	if err != nil {
		return delivery.ClaimResult{}, err
	}
	defer stop()
	if q.store.idempotencyContract == "" {
		return delivery.ClaimResult{}, delivery.ErrForbidden
	}
	claim, err := q.store.claimSelected(work, q.request, &fence, selection)
	if err != nil || !claim.Claimed {
		return claim, err
	}
	if err := q.allow(work); err != nil {
		//glippy:ignore context/no-background -- Carry the original no-invocation cleanup through cancellation.
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), q.store.maximumDuration)
		defer finish()
		_, _ = q.store.Complete(cleanup, delivery.CompleteRequest{TenantID: fence.TenantID, IntentID: intent, WorkerID: fence.WorkerID, Generation: claim.Attempt.Generation})
		return delivery.ClaimResult{}, err
	}
	return claim, nil
}
