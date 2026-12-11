package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationSignupOutputWorker borrows a Reference graph for opt-in,
// trusted disposal of one original committed password-signup output.
type UserAnonymizationSignupOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationSignupOutput returns the selected direct-Go worker.
// Keeping the migration history alone does not enable this handle.
func (f FeatureSet) UserAnonymizationSignupOutput() (*UserAnonymizationSignupOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || !graph.userAnonymization.signupOutputEnabled {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationSignupOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Erase disposes only generated ciphertext for the admitted account's original
// committed password signup. A Staged result here means the transaction has
// committed, including an exact retry of an earlier committed disposition.
// Held and Absent are read-only outcomes. Errors return no disposition; after
// an uncertain commit, retry the same scope. The original signup input, receipt,
// registration and delivery stay intact. This is not a consumer acknowledgement.
func (w *UserAnonymizationSignupOutputWorker) Erase(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.UserAnonymizeSignupOutputResult, error) {
	var zero kernel.UserAnonymizeSignupOutputResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, s, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if !s.signupOutputEnabled {
		return zero, identity.UnavailableError{}
	}
	call, cancel := context.WithTimeout(call, 5*time.Second)
	defer cancel()
	tx, err := w.service.state.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, checkFailure(call, err)
	}
	defer func() {
		cleanup, finish := context.WithTimeout(context.WithoutCancel(call), time.Second)
		defer finish()
		_ = tx.Rollback(cleanup)
	}()
	result, err := kernel.StageUserAnonymizeSignupOutputErasure(call, tx, scope, kernel.UserAnonymizeSignupOutputSelection(s.passwordOutputSelection))
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	switch result.Status {
	case kernel.UserAnonymizeSignupOutputAbsent, kernel.UserAnonymizeSignupOutputHeld:
		return result, nil
	case kernel.UserAnonymizeSignupOutputStaged:
		if err := tx.Commit(call); err != nil {
			return zero, identity.UnavailableError{}
		}
		return result, nil
	default:
		return zero, identity.UnavailableError{}
	}
}
