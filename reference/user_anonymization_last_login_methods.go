package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// UserAnonymizationLastLoginMethodWorker borrows the initialized primary graph
// for bounded cleanup of last-login preferences. It owns no background work.
type UserAnonymizationLastLoginMethodWorker struct{ service UserAnonymizationService }

// UserAnonymizationLastLoginMethods returns the separately opted-in worker.
func (f FeatureSet) UserAnonymizationLastLoginMethods() (*UserAnonymizationLastLoginMethodWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed {
		return nil, identity.UnavailableError{}
	}
	n := f.state.features.userAnonymization
	if n == nil || n.lastLogin == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationLastLoginMethodWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep uses the original admitted scope from trusted worker dispatch. The
// primary rechecks the retained contract and current hold in the removal
// transaction. Draining preferences does not acknowledge the session owner.
func (w *UserAnonymizationLastLoginMethodWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (sessionpg.LastLoginMethodSweepResult, error) {
	var zero sessionpg.LastLoginMethodSweepResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, n, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if n.lastLogin == nil {
		return zero, identity.UnavailableError{}
	}
	return n.lastLogin.Sweep(ctx, scope, limit)
}
