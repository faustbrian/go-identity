package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// UserAnonymizationSessionPayloadWorker borrows the initialized primary graph
// for bounded cleanup of prunable session payloads. It owns no background work.
type UserAnonymizationSessionPayloadWorker struct{ service UserAnonymizationService }

// UserAnonymizationSessionPayloads returns the separately opted-in worker.
func (f FeatureSet) UserAnonymizationSessionPayloads() (*UserAnonymizationSessionPayloadWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	n := f.state.features.userAnonymization
	if n == nil || n.payloads == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationSessionPayloadWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep uses the exact original admitted scope, not user-supplied request
// data. The native worker rechecks legal hold and retention in the removal
// transaction. Draining these payloads does not acknowledge the session owner
// or complete the cascade.
func (w *UserAnonymizationSessionPayloadWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (sessionpg.SessionPayloadSweepResult, error) {
	var zero sessionpg.SessionPayloadSweepResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if n.payloads == nil {
		return zero, identity.UnavailableError{}
	}
	return n.payloads.Sweep(ctx, scope, limit)
}
