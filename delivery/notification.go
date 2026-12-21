package delivery

import "context"

// NotificationRequest selects one already reconciled ordinary notification
// generation. It is not evidence that a retry is authorized or due. The owned
// queue must verify its immutable selected template/provider profile, original
// idempotency contract, retry-wait checkpoint and current authority before
// acquiring a new invocation. Unknown effects and credential purposes are not
// supported by this operation.
type NotificationRequest struct {
	IntentID           IntentID
	ExpectedGeneration uint32
}

// Validate checks the exact target shape, not durable retry authority.
func (r NotificationRequest) Validate() error {
	if safeIntent(r.IntentID) == "" || r.ExpectedGeneration == 0 || r.ExpectedGeneration == ^uint32(0) {
		return ErrInvalidInput
	}
	return nil
}

// NotificationQueue is an optional owned-adapter port for explicitly selected
// reconciled ordinary notification work. It is not a consumer retry engine.
// ClaimNotification must return no claim until the retained checkpoint is due,
// and must reject unknown effects, unselected profiles and stale generations
// before acquiring an invocation. A successful claim advances generation once
// and retains the original payload, expiry and provider key. Complete remains
// the same generation-fenced owner as ordinary processing.
type NotificationQueue interface {
	WorkerQueue
	ClaimNotification(context.Context, ClaimRequest, NotificationRequest) (ClaimResult, error)
}

// ProcessNotification explicitly processes at most one selected ordinary notice
// through this worker's existing capacity, Sender and completion owner. It does
// not enable retries in ProcessOne, resubmit unknown effects, or accept an
// arbitrary caller-supplied claim. The worker must be retained across calls to
// share capacity with ProcessOne. Unsupported queues return ErrForbidden.
// Cancellation, lease deadlines and bounded synchronous completion are identical
// to ProcessOne. Ambiguous completion never authorizes another invocation.
func (w *Worker) ProcessNotification(ctx context.Context, scope ClaimRequest, request NotificationRequest) (ProcessResult, error) {
	if w == nil || w.processor == nil || request.Validate() != nil {
		return ProcessResult{}, ErrInvalidInput
	}
	q, ok := w.processor.queue.(NotificationQueue)
	if !ok {
		return ProcessResult{}, ErrForbidden
	}
	return w.processor.processClaim(ctx, scope, func(ctx context.Context, scope ClaimRequest) (ClaimResult, error) {
		claim, err := q.ClaimNotification(ctx, scope, request)
		if err != nil {
			return ClaimResult{}, err
		}
		if claim.Claimed && (claim.Attempt.IntentID != request.IntentID || claim.Attempt.Generation != request.ExpectedGeneration+1 || claim.Attempt.MessagePurpose != "notification") {
			return ClaimResult{}, ErrInvalidInput
		}
		return claim, nil
	})
}
