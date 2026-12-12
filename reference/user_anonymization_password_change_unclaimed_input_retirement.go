package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationPasswordChangeUnclaimedInputWorker borrows the selected
// native Password owner for one exact original in a pending cascade. It
// does not enumerate without explicit discovery selection or acknowledge
// the Password consumer.
type UserAnonymizationPasswordChangeUnclaimedInputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordChangeUnclaimedInputs returns the explicit
// retirement worker. Retaining history or selecting the committed-input
// sweep never enables this worker.
func (f FeatureSet) UserAnonymizationPasswordChangeUnclaimedInputs() (*UserAnonymizationPasswordChangeUnclaimedInputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordChangeUnclaimed == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordChangeUnclaimedInputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Discover authenticates one bounded page of original IDs. Use an empty
// cursor to start, and finish or retry exact Retire for the returned originals
// before advancing NextAfter. More may be true even with no matches. A hold
// exposes no progress. The transaction closes before any Retire can begin.
// Exhaustion is not Password clearance. Exact-only mode cannot Discover.
func (w *UserAnonymizationPasswordChangeUnclaimedInputWorker) Discover(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (kernel.UserAnonymizePasswordChangeUnclaimedInputCandidates, error) {
	var zero kernel.UserAnonymizePasswordChangeUnclaimedInputCandidates
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	if limit < 1 || limit > 16 {
		return zero, identity.InvalidInputError{Field: "password_change_unclaimed_input_discovery_limit"}
	}
	call, release, state, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer release()
	if !state.passwordChangeUnclaimedDiscovery || state.passwordChangeUnclaimed == nil {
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
	selection := kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: state.passwordSelection.Contract, RetentionPolicyVersion: state.passwordSelection.RetentionPolicyVersion,
	}
	return state.passwordChangeUnclaimed.ListUnclaimedPasswordChangeInputCandidates(call, tx, scope, selection, after, limit)
}

// Retire commits the original's permanent refusal and sealed-input erasure
// together. Staged means the fresh transaction committed or confirmed the
// identical prior retirement. Held and Other change nothing. Retry an
// uncertain commit with the same scope and original. A claimed original is
// not adopted, and this result does not finalize account anonymization.
func (w *UserAnonymizationPasswordChangeUnclaimedInputWorker) Retire(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (kernel.UserAnonymizePasswordChangeUnclaimedInputRetirement, error) {
	if w == nil {
		return 0, identity.UnavailableError{}
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return 0, identity.InvalidInputError{Field: "password_change_unclaimed_input_original"}
	}
	call, release, state, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return 0, err
	}
	defer release()
	if state.passwordChangeUnclaimed == nil {
		return 0, identity.UnavailableError{}
	}
	call, cancel := context.WithTimeout(call, 5*time.Second)
	defer cancel()
	tx, err := w.service.state.pool.Raw().BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return 0, checkFailure(call, err)
	}
	defer func() {
		cleanup, finish := context.WithTimeout(context.WithoutCancel(call), time.Second)
		defer finish()
		_ = tx.Rollback(cleanup)
	}()
	selection := kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: state.passwordSelection.Contract, RetentionPolicyVersion: state.passwordSelection.RetentionPolicyVersion,
	}
	result, err := state.passwordChangeUnclaimed.StageUnclaimedPasswordChangeInputRetirement(call, tx, scope, selection, original)
	if err != nil {
		return 0, err
	}
	if err := call.Err(); err != nil {
		return 0, checkFailure(call, err)
	}
	switch result {
	case kernel.UserAnonymizePasswordChangeUnclaimedInputRetirementHeld, kernel.UserAnonymizePasswordChangeUnclaimedInputRetirementOther:
		return result, nil
	case kernel.UserAnonymizePasswordChangeUnclaimedInputRetirementStaged:
		if err := tx.Commit(call); err != nil {
			return 0, identity.UnavailableError{}
		}
		return result, nil
	default:
		return 0, identity.UnavailableError{}
	}
}
