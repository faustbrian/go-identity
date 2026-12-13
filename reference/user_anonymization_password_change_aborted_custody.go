package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationPasswordChangeAbortedCustodyWorker erases one exact aborted
// Password change under its pending anonymization. Bounded discovery requires
// separate selection.
type UserAnonymizationPasswordChangeAbortedCustodyWorker struct{ service UserAnonymizationService }

// UserAnonymizationPasswordChangeAbortedCustody exposes the explicitly selected
// worker. Retaining guard history or selecting another Password eraser does
// not enable it.
func (f FeatureSet) UserAnonymizationPasswordChangeAbortedCustody() (*UserAnonymizationPasswordChangeAbortedCustodyWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.passwordChangeAbortedCustody == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPasswordChangeAbortedCustodyWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Discover authenticates one bounded page of original aborted change IDs.
// Begin with an empty cursor and finish or retry each returned original with
// Erase before advancing NextAfter. A skipped page may have More without IDs;
// a hold supplies neither. The read transaction ends before Erase begins.
// Exhaustion is not Password clearance. Exact-only mode cannot Discover.
func (w *UserAnonymizationPasswordChangeAbortedCustodyWorker) Discover(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after identity.CommandID, limit int) (kernel.UserAnonymizePasswordChangeAbortedCustodyCandidates, error) {
	var zero kernel.UserAnonymizePasswordChangeAbortedCustodyCandidates
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	if limit < 1 || limit > 16 {
		return zero, identity.InvalidInputError{Field: "password_change_aborted_custody_discovery_limit"}
	}
	call, release, state, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer release()
	if !state.passwordChangeAbortedDiscovery || state.passwordChangeAbortedCustody == nil {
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
	return state.passwordChangeAbortedCustody.ListAbortedPasswordChangeCustodyCandidates(call, tx, scope, selection, after, limit)
}

// Erase commits paired erasure for the exact aborted original, or confirms the
// identical prior erasure. Held and Other change nothing. Retry an uncertain
// outcome with identical scope and original command ID. The original audited
// noncommit remains available; this never acknowledges Password cleanup.
func (w *UserAnonymizationPasswordChangeAbortedCustodyWorker) Erase(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (kernel.UserAnonymizePasswordChangeAbortedCustodyErasure, error) {
	if w == nil {
		return 0, identity.UnavailableError{}
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return 0, identity.InvalidInputError{Field: "password_change_aborted_custody_original"}
	}
	call, release, state, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return 0, err
	}
	defer release()
	if state.passwordChangeAbortedCustody == nil {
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
	result, err := state.passwordChangeAbortedCustody.StageAbortedPasswordChangeCustodyErasure(call, tx, scope, selection, original)
	if err != nil {
		return 0, err
	}
	if err := call.Err(); err != nil {
		return 0, checkFailure(call, err)
	}
	switch result {
	case kernel.UserAnonymizePasswordChangeAbortedCustodyErasureHeld, kernel.UserAnonymizePasswordChangeAbortedCustodyErasureOther:
		return result, nil
	case kernel.UserAnonymizePasswordChangeAbortedCustodyErasureStaged:
		if err := tx.Commit(call); err != nil {
			return 0, identity.UnavailableError{}
		}
		return result, nil
	default:
		return 0, identity.UnavailableError{}
	}
}
