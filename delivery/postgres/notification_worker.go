package postgres

import (
	"context"

	"github.com/faustbrian/go-identity/delivery"
)

var _ delivery.NotificationQueue = (*workerQueue)(nil)

// ProcessNotification explicitly processes one selected reconciled ordinary
// notification using this worker's existing callback capacity, Sender and
// generation-fenced completion. NotificationRetryProfile and the original
// idempotency contract must already be selected; this operation cannot enable
// them for old work. Unknown effects, other purposes, missing checkpoints and
// stale generations are rejected before leasing or changing state. Before the
// retained retry instant it returns Claimed=false. It starts no retry loop and
// does not change ordinary ProcessOne or manual Resubmit behavior.
func (w *Worker) ProcessNotification(ctx context.Context, request delivery.NotificationRequest) (delivery.ProcessResult, error) {
	if w == nil || w.processor == nil || w.queue == nil {
		return delivery.ProcessResult{}, delivery.ErrInvalidInput
	}
	return w.processor.ProcessNotification(ctx, w.queue.request, request)
}

func (q *workerQueue) ClaimNotification(ctx context.Context, scope delivery.ClaimRequest, request delivery.NotificationRequest) (delivery.ClaimResult, error) {
	if q == nil || q.store == nil || request.Validate() != nil {
		return delivery.ClaimResult{}, delivery.ErrInvalidInput
	}
	if scope != q.request || q.store.notificationRetry == nil {
		return delivery.ClaimResult{}, delivery.ErrForbidden
	}
	return q.resubmitSelected(ctx, request.IntentID, request.ExpectedGeneration, resubmitReconciledNotification)
}
