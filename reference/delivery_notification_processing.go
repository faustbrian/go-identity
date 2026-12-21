package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
)

// ProcessDeliveryNotification explicitly processes one selected reconciled
// ordinary notification on the retained worker at index. The native owner
// verifies its selected profile, original provider contract, current authority,
// retry-wait generation and due checkpoint; this entry grants no retry authority.
// It shares graph readiness, lifetime and delivery capacity with ProcessDeliveryOne
// and delegates unchanged to the same worker's Sender and completion owner.
// Unknown effects and credential purposes are unsupported. No polling loop or
// automatic retry is created, and ordinary processing is unchanged. Copies of
// WorkerSet share the same owners and capacity; retain the composed set.
func (w WorkerSet) ProcessDeliveryNotification(ctx context.Context, index int, request delivery.NotificationRequest) (delivery.ProcessResult, error) {
	bounded, worker, done, err := w.enterDeliveryWorker(ctx, index)
	if err != nil {
		return delivery.ProcessResult{}, err
	}
	defer done()
	return worker.ProcessNotification(bounded, request)
}

// One graph-wide sender budget dominates ordinary and explicit processing on
// all tenant/provider worker entries. Capacity is acquired before native leasing.
func (w WorkerSet) enterDeliveryWorker(ctx context.Context, index int) (context.Context, *deliverypg.Worker, func(), error) {
	bounded, leave, err := w.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	if index < 0 || index >= len(w.delivery) {
		leave()
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_worker"}
	}
	slots := w.state.features.deliverySlots
	select {
	case slots <- struct{}{}:
	case <-bounded.Done():
		leave()
		return nil, nil, nil, bounded.Err()
	}
	done := func() {
		<-slots
		leave()
	}
	if err := bounded.Err(); err != nil {
		done()
		return nil, nil, nil, err
	}
	return bounded, w.delivery[index], done, nil
}
