package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// UserAnonymizationDeliveryCompletionMigrationNamespace owns the retained
// native identity/delivery anonymization acknowledgement table.
const UserAnonymizationDeliveryCompletionMigrationNamespace = "identity_delivery_user_anonymization_completion"

// UserAnonymizationDeliveryCompletionConfig selects the identity/delivery
// acknowledgement and its owner application. It requires the queued payload
// cleaner with expired-uncertain erasure, and the signup, reset and
// magic-link erasers whenever those flows are composed, so every payload the
// completion waits for has an eraser. Keep historical keys while their
// acknowledgements need to remain readable.
type UserAnonymizationDeliveryCompletionConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

type deliveryCompletionState struct {
	completion  *deliverypg.UserAnonymizeDeliveryCompletion
	application *kernel.UserAnonymizeDeliveryApplication
}

func composeUserAnonymizationDeliveryCompletion(c StoreConfiguration, pool *database.Pool, crypto *envelope.Service, maximum time.Duration) (*deliveryCompletionState, error) {
	n := c.UserAnonymization
	if n.DeliveryCompletion == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_user_anonymization_delivery_completion"}
	q := n.QueuedDelivery
	if c.Delivery == nil || q == nil || !q.EnableExpiredUncertain || q.EnableSignup != (c.PasswordSignup != nil) ||
		q.EnableEmailReset != (c.PasswordReset != nil && c.PasswordReset.Native.Request != nil) || q.EnableMagicLink != (c.MagicLink != nil) {
		return nil, invalid
	}
	custody, err := deliverypg.NewContributor(c.Delivery.Enqueue.Custody, crypto)
	if err != nil {
		return nil, invalid
	}
	keys := n.DeliveryCompletion
	contract := n.ConsumerContracts["identity/delivery"]
	completion, err := deliverypg.NewUserAnonymizeDeliveryCompletion(pool, custody, deliverypg.UserAnonymizeDeliveryCompletionConfig{
		MaximumDuration: min(maximum, 5*time.Second), ConsumerContract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion,
		CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys,
	})
	if err != nil {
		return nil, invalid
	}
	// The owner application borrows the same native completion as its
	// trusted source, under the same contract and retention.
	application, err := kernel.NewUserAnonymizeDeliveryApplication(pool, kernel.UserAnonymizeDeliveryApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion, MaximumDuration: maximum, Completion: completion,
	})
	if err != nil {
		return nil, err
	}
	return &deliveryCompletionState{completion: completion, application: application}, nil
}

func deliveryCompletionMigration(ctx context.Context) ([]migrations.Migration, error) {
	return (deliverypg.UserAnonymizeDeliveryCompletionMigrationSource{Version: 1}).Load(ctx)
}

func deliveryCompletionStorageGuard() migrationGuard {
	return migrationGuard{version: 1, schema: "identity", tables: []string{"delivery_user_anonymize_completions"},
		functions: []string{"keep_delivery_user_anonymize_completion"}}
}

// Complete records the sole identity/delivery acknowledgement once no payload
// attributable to the user holds ciphertext. A pending result means a hold or
// a remaining payload: run the erasers, or wait for an in-flight or not yet
// due message, and retry. It does not finalize the account.
func (w *UserAnonymizationQueuedDeliveryWorker) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (deliverypg.UserAnonymizeDeliveryCompletionResult, error) {
	call, done, state, err := w.enterCompletion(ctx, scope.TenantID)
	if err != nil {
		return deliverypg.UserAnonymizeDeliveryCompletionResult{}, err
	}
	defer done()
	return state.completion.Complete(call, scope)
}

// CompletionStatus authenticates the original acknowledgement for the exact
// trusted scope, without erasing or signing again.
func (w *UserAnonymizationQueuedDeliveryWorker) CompletionStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	call, done, state, err := w.enterCompletion(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	return state.completion.Status(call, scope)
}

// ApplyToOwner records the original signed acknowledgement for this exact
// scope with the identity owner. It neither erases more nor finalizes the
// account.
func (w *UserAnonymizationQueuedDeliveryWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeDelivery, error) {
	call, done, state, err := w.enterCompletion(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeDelivery{}, err
	}
	defer done()
	return state.application.Apply(call, scope)
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationQueuedDeliveryWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeDelivery, error) {
	call, done, state, err := w.enterCompletion(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeDelivery{}, err
	}
	defer done()
	return state.application.Status(call, scope)
}

func (w *UserAnonymizationQueuedDeliveryWorker) enterCompletion(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *deliveryCompletionState, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.deliveryCompletion == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.deliveryCompletion, nil
}

// EraseExpiredUncertainSignup erases the original signup verification message
// once it is due and still submitted or unknown, when both expired and signup
// erasure are selected. It acknowledges nothing.
func (w *UserAnonymizationQueuedDeliveryWorker) EraseExpiredUncertainSignup(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (deliverypg.UserAnonymizeExpiredPayloadResult, error) {
	var zero deliverypg.UserAnonymizeExpiredPayloadResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if !s.expiredDeliveryEnabled || !s.signupDeliveryEnabled || s.queuedDelivery == nil {
		return zero, identity.UnavailableError{}
	}
	return s.queuedDelivery.EraseExpiredUncertainSignup(call, scope)
}

// EraseExpiredUncertainEmailReset erases one window of due submitted or
// unknown email reset messages, when both expired and reset erasure are
// selected. Continue with NextAfter while More; it acknowledges nothing.
func (w *UserAnonymizationQueuedDeliveryWorker) EraseExpiredUncertainEmailReset(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (deliverypg.UserAnonymizeResetPayloadResult, error) {
	var zero deliverypg.UserAnonymizeResetPayloadResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if !s.expiredDeliveryEnabled || !s.resetDeliveryEnabled || s.queuedDelivery == nil {
		return zero, identity.UnavailableError{}
	}
	return s.queuedDelivery.EraseExpiredUncertainEmailReset(call, scope, after, limit)
}

// EraseExpiredUncertainMagicLink erases one window of due submitted or
// unknown magic-link messages issued to the existing account, when both
// expired and magic-link erasure are selected. Continue with NextAfter while
// More; it acknowledges nothing.
func (w *UserAnonymizationQueuedDeliveryWorker) EraseExpiredUncertainMagicLink(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (deliverypg.UserAnonymizeExpiredMagicLinkPayloadResult, error) {
	var zero deliverypg.UserAnonymizeExpiredMagicLinkPayloadResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if !s.expiredDeliveryEnabled || !s.magicLinkDeliveryEnabled || s.queuedDelivery == nil {
		return zero, identity.UnavailableError{}
	}
	return s.queuedDelivery.EraseExpiredUncertainMagicLink(call, scope, after, limit)
}
