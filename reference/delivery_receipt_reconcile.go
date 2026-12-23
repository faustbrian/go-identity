package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
)

// RecordDeliveryReceipt records one authenticated provider receipt through the
// graph's native delivery owner. Select Delivery.Enqueue.Receipts and install
// its receipt migrations first; unselected, the native owner refuses the request.
//
// The native owner verifies the signed callback against the configured
// provider key before any reservation, binds the provider service account,
// tenant, effect, retained provider version and current policy, and then
// records the receipt, protected audit and lifecycle event atomically. It
// never calls a provider. Exact replay returns the original result; changed
// evidence under the same command conflicts. The call shares the graph's
// readiness, tenant admission, deadline and Close/drain.
func (f FeatureSet) RecordDeliveryReceipt(ctx context.Context, r deliverypg.ReceiptCommandRequest) (delivery.ReceiptRecordResult, error) {
	owner, bounded, done, err := f.enterDelivery(ctx, r.Binding.TenantID)
	if err != nil {
		return delivery.ReceiptRecordResult{}, err
	}
	defer done()
	return owner.RecordReceipt(bounded, r)
}

// ReconcileDelivery settles one outcome-unknown or cancellation-pending
// delivery from authenticated provider evidence through the graph's native
// owner. Select Delivery.Enqueue.Reconciliation and install its migrations
// first; unselected, the native owner refuses the request.
//
// The native owner queries only the configured provider for the exact
// generation and checkpoint, records confirmed, rejected, cancelled, retryable
// or still-unknown, and never resubmits unless the pinned provider idempotency
// contract allows it. It shares the graph's readiness, tenant admission,
// deadline and Close/drain.
func (f FeatureSet) ReconcileDelivery(ctx context.Context, r deliverypg.ReconcileCommandRequest) (delivery.ReconcileResult, error) {
	owner, bounded, done, err := f.enterDelivery(ctx, r.Binding.TenantID)
	if err != nil {
		return delivery.ReconcileResult{}, err
	}
	defer done()
	return owner.Reconcile(bounded, r)
}

func (f FeatureSet) enterDelivery(ctx context.Context, tenant identity.TenantID) (*deliverypg.EnqueueService, context.Context, func(), error) {
	s := f.state
	if s == nil {
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_delivery"}
	}
	bounded, done, err := (composedPasswordReset{state: s}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	s.mu.Lock()
	owner := s.features.delivery
	s.mu.Unlock()
	if owner == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return owner, bounded, done, nil
}
