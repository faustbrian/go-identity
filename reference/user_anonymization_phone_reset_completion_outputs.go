package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationPhoneResetCompletionOutputWorker borrows an initialized
// graph for trusted phone-only cleanup. It starts no jobs and adds no route.
type UserAnonymizationPhoneResetCompletionOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPhoneResetCompletionOutputs returns the selected trusted
// worker. Retaining history or selecting the email sweep does not activate it.
func (f FeatureSet) UserAnonymizationPhoneResetCompletionOutputs() (*UserAnonymizationPhoneResetCompletionOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.phoneResetOutputs == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPhoneResetCompletionOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases generated output for at most 16 original committed phone
// resets in the exact pending cascade. Begin with an empty after and continue
// with NextAfter while More. Holds and errors do not advance progress; retry
// the same scope and original cursor after an uncertain commit. This does not
// acknowledge cleanup, alter authentication effects or finalize the account.
func (w *UserAnonymizationPhoneResetCompletionOutputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (UserAnonymizationPasswordResetCompletionOutputSweepResult, error) {
	if w == nil {
		return UserAnonymizationPasswordResetCompletionOutputSweepResult{}, identity.UnavailableError{}
	}
	result, err := w.service.sweepPasswordOrigins(ctx, scope, after, limit, phoneResetOutputSweep)
	return UserAnonymizationPasswordResetCompletionOutputSweepResult(result), err
}
