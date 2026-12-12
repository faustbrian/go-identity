package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationSignupInputWorker borrows a Reference graph to dispose of
// one original committed signup input while preserving native browser recovery.
type UserAnonymizationSignupInputWorker struct {
	service UserAnonymizationService
	signup  *passwordpg.SignupService
}

// UserAnonymizationSignupInput returns the selected trusted direct-Go worker.
// Retaining history alone does not enable disposal.
func (f FeatureSet) UserAnonymizationSignupInput() (*UserAnonymizationSignupInputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil ||
		!graph.userAnonymization.signupInputEnabled || graph.passwordSignup == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationSignupInputWorker{service: UserAnonymizationService{state: f.state}, signup: graph.passwordSignup}, nil
}

// Erase reads exact custody, releases its transaction before sealing the
// recovery proof, then rechecks custody and the current hold in a separate
// write transaction. Staged reports a committed disposition (including replay);
// Held and Absent do not write. An error reports no success; retry the same
// scope after an uncertain commit. This does not acknowledge the cascade.
func (w *UserAnonymizationSignupInputWorker) Erase(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.UserAnonymizeSignupInputResult, error) {
	var zero kernel.UserAnonymizeSignupInputResult
	if w == nil || w.signup == nil {
		return zero, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	if !state.signupInputEnabled {
		return zero, identity.UnavailableError{}
	}
	call, cancel := context.WithTimeout(call, 5*time.Second)
	defer cancel()
	selection := kernel.UserAnonymizeSignupInputSelection(state.passwordSelection)
	custody, err := w.readCustody(call, scope, selection)
	defer clear(custody.Ciphertext)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	switch custody.Status {
	case kernel.UserAnonymizeSignupInputAbsent, kernel.UserAnonymizeSignupInputHeld, kernel.UserAnonymizeSignupInputStaged:
		return kernel.UserAnonymizeSignupInputResult{Status: custody.Status}, nil
	case kernel.UserAnonymizeSignupInputRetained:
		// Sealing may call a remote provider; the read transaction is closed.
	default:
		return zero, identity.UnavailableError{}
	}
	proof, err := w.signup.PrepareUserAnonymizeSignupInputProof(call, custody)
	clear(custody.Ciphertext)
	defer clear(proof.Ciphertext)
	if err != nil {
		return zero, err
	}
	tx, err := w.service.state.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, checkFailure(call, err)
	}
	defer func() { _ = closeSignupInputTransaction(call, tx) }()
	result, err := kernel.StageUserAnonymizeSignupInputErasure(call, tx, scope, selection, proof)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	switch result.Status {
	case kernel.UserAnonymizeSignupInputAbsent, kernel.UserAnonymizeSignupInputHeld:
		return result, nil
	case kernel.UserAnonymizeSignupInputStaged:
		if err := tx.Commit(call); err != nil {
			return zero, identity.UnavailableError{}
		}
		return result, nil
	default:
		return zero, identity.UnavailableError{}
	}
}

func (w *UserAnonymizationSignupInputWorker) readCustody(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeSignupInputSelection) (kernel.UserAnonymizeSignupInputCustody, error) {
	tx, err := w.service.state.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return kernel.UserAnonymizeSignupInputCustody{}, checkFailure(ctx, err)
	}
	custody, readErr := kernel.ReadUserAnonymizeSignupInputCustody(ctx, tx, scope, selection)
	closeErr := closeSignupInputTransaction(ctx, tx)
	if readErr != nil {
		return custody, readErr
	}
	if closeErr != nil {
		return custody, checkFailure(ctx, closeErr)
	}
	return custody, nil
}

func closeSignupInputTransaction(ctx context.Context, tx pgx.Tx) error {
	cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer done()
	return tx.Rollback(cleanup)
}
