package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// PhoneLifecycleCheckpointWorker binds explicit identity/phone anonymization
// policy to this graph's same primary and lifetime. It owns no background
// work and cannot finalize an identity cascade. The deployment's scheduler
// must call PurgeExpiredPhoneVerificationHistory periodically; until it runs,
// expired retired history stays pseudonymous.
type PhoneLifecycleCheckpointWorker struct {
	service     UserAnonymizationService
	native      *kernel.PhoneLifecycleContributor
	application *kernel.UserAnonymizePhoneApplication
}

func (*PhoneLifecycleCheckpointWorker) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.PhoneLifecycleCheckpointWorker(redacted)"))
}

// PhoneLifecycleCheckpoints selects the native phone anonymization consumer
// only on a live graph with the identity anonymization owner. Install the
// phone verification history and PhoneAnonymizationMigrationSource first.
// The exact frozen admission must match c's policy and contract;
// configuration itself grants no erase authority. identity/mfa erases first:
// a phone still referenced by an SMS factor is refused without writes.
func (f FeatureSet) PhoneLifecycleCheckpoints(c kernel.PhoneLifecycleConfig) (*PhoneLifecycleCheckpointWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.userAnonymization == nil {
		return nil, identity.UnavailableError{}
	}
	native, err := kernel.NewPhoneLifecycleContributor(f.state.pool, c)
	if err != nil {
		return nil, err
	}
	if !f.state.features.userAnonymization.phoneApplication {
		return &PhoneLifecycleCheckpointWorker{service: UserAnonymizationService(f), native: native}, nil
	}
	// The owner application borrows this same native checkpoint as its
	// trusted completion source, under the same contract and retention.
	application, err := kernel.NewUserAnonymizePhoneApplication(f.state.pool, kernel.UserAnonymizePhoneApplicationConfig{
		ConsumerContract: c.ConsumerContract, RetentionPolicyVersion: c.RetentionPolicyVersion,
		MaximumDuration: c.MaximumDuration, Completion: native,
	})
	if err != nil {
		return nil, err
	}
	return &PhoneLifecycleCheckpointWorker{service: UserAnonymizationService(f), native: native, application: application}, nil
}

// ContributeLifecycle conserves original native admission and
// same-transaction checkpoint ownership. Closing the graph denies new calls.
func (w *PhoneLifecycleCheckpointWorker) ContributeLifecycle(ctx context.Context, c kernel.PhoneLifecycleCommand) (kernel.PhoneLifecycleResult, error) {
	if w == nil || w.native == nil {
		return kernel.PhoneLifecycleResult{}, identity.UnavailableError{}
	}
	call, done, _, err := w.service.enter(ctx, c.TenantID)
	if err != nil {
		return kernel.PhoneLifecycleResult{}, err
	}
	defer done()
	return w.native.ContributeLifecycle(call, c)
}

// ApplyToOwner records the original signed phone checkpoint for this exact
// scope in the identity owner's applications. Before any checkpoint it
// reports kernel.ErrUserAnonymizeCompletionPending and records nothing.
func (w *PhoneLifecycleCheckpointWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizePhone, error) {
	if w == nil || w.application == nil {
		return kernel.AppliedUserAnonymizePhone{}, identity.UnavailableError{}
	}
	call, done, _, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizePhone{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(w.application.Apply(call, scope))
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *PhoneLifecycleCheckpointWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizePhone, error) {
	if w == nil || w.application == nil {
		return kernel.AppliedUserAnonymizePhone{}, identity.UnavailableError{}
	}
	call, done, _, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizePhone{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(w.application.Status(call, scope))
}

// PurgeExpiredPhoneVerificationHistory deletes at most limit (1..1000)
// retired verification-history rows of tenant whose retention ended. Call it
// on a schedule until it returns fewer than limit.
func (w *PhoneLifecycleCheckpointWorker) PurgeExpiredPhoneVerificationHistory(ctx context.Context, tenant identity.TenantID, limit int) (int, error) {
	if w == nil || w.native == nil {
		return 0, identity.UnavailableError{}
	}
	call, done, _, err := w.service.enter(ctx, tenant)
	if err != nil {
		return 0, err
	}
	defer done()
	return w.native.PurgeExpiredPhoneVerificationHistory(call, tenant, limit)
}
