package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationPhoneResetRequestModernInputWorker uses the selected native
// Password owner. It adds no route, background job or clearance authority.
type UserAnonymizationPhoneResetRequestModernInputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPhoneResetRequestModernInputs returns the trusted Go worker
// only when explicitly selected. Retaining history does not expose it.
func (f FeatureSet) UserAnonymizationPhoneResetRequestModernInputs() (*UserAnonymizationPhoneResetRequestModernInputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.phoneResetModernInputs == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPhoneResetRequestModernInputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Observe inspects one recipient window of at most 32 modern prepared inputs.
// Start with an empty cursor. A hold returns no progress. The transaction is
// finished before the caller can retire an original; a page is not a reservation.
// Resolve every reported candidate before advancing to NextAfter, which may
// advance past already claimed mappings. An empty page is not clearance.
func (w *UserAnonymizationPhoneResetRequestModernInputWorker) Observe(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (kernel.UserAnonymizePhoneResetRequestModernInputPage, error) {
	if limit < 1 || limit > 32 {
		return kernel.UserAnonymizePhoneResetRequestModernInputPage{}, identity.InvalidInputError{Field: "phone_reset_request_modern_input_limit"}
	}
	call, state, tx, finish, err := w.begin(ctx, scope.TenantID)
	if err != nil {
		return kernel.UserAnonymizePhoneResetRequestModernInputPage{}, err
	}
	defer finish()
	return state.phoneResetModernInputs.ObserveModernResetRequestInputs(call, tx, scope, kernel.UserAnonymizePhoneResetRequestInputSelection(state.passwordSelection), after, limit)
}

// Retire commits refusal and input erasure for one exact original in a new
// transaction. Staged means the native operation committed, or recognized the
// identical prior commit. On an uncertain commit retry the same scope and
// original. Held and Other change nothing; none of these results acknowledges
// Password or advances account anonymization.
func (w *UserAnonymizationPhoneResetRequestModernInputWorker) Retire(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (kernel.UserAnonymizePhoneResetRequestModernInputRetirement, error) {
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return 0, identity.InvalidInputError{Field: "phone_reset_request_modern_input_original"}
	}
	call, state, tx, finish, err := w.begin(ctx, scope.TenantID)
	if err != nil {
		return 0, err
	}
	defer finish()
	result, err := state.phoneResetModernInputs.StageModernResetRequestInputRetirement(call, tx, scope, kernel.UserAnonymizePhoneResetRequestInputSelection(state.passwordSelection), original)
	if err != nil {
		return 0, err
	}
	if err := call.Err(); err != nil {
		return 0, err
	}
	switch result {
	case kernel.UserAnonymizePhoneResetRequestModernInputRetirementHeld, kernel.UserAnonymizePhoneResetRequestModernInputRetirementOther:
		return result, nil
	case kernel.UserAnonymizePhoneResetRequestModernInputRetirementStaged:
		if err := tx.Commit(call); err != nil {
			return 0, identity.UnavailableError{}
		}
		return result, nil
	default:
		return 0, identity.UnavailableError{}
	}
}

func (w *UserAnonymizationPhoneResetRequestModernInputWorker) begin(ctx context.Context, tenant identity.TenantID) (context.Context, *userAnonymizationState, pgx.Tx, func(), error) {
	if w == nil {
		return nil, nil, nil, nil, identity.UnavailableError{}
	}
	call, release, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if state.phoneResetModernInputs == nil {
		release()
		return nil, nil, nil, nil, identity.UnavailableError{}
	}
	call, cancel := context.WithTimeout(call, 5*time.Second)
	tx, err := w.service.state.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		err = checkFailure(call, err)
		cancel()
		release()
		return nil, nil, nil, nil, err
	}
	finish := func() {
		defer release()
		defer cancel()
		bounded, stop := context.WithTimeout(context.WithoutCancel(call), time.Second)
		defer stop()
		_ = tx.Rollback(bounded)
	}
	return call, state, tx, finish, nil
}
