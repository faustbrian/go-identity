package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// DurableProgress reads this family's committed cursor under the original
// pending admission. A current hold hides progress. After a lost commit reply,
// read this cursor before choosing whether to retry the original predecessor.
// Exhaustion does not acknowledge the Password consumer or close the account.
func (w *UserAnonymizationPasswordChangeOutputWorker) DurableProgress(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.UserAnonymizePasswordChangeOutputProgress, error) {
	var zero kernel.UserAnonymizePasswordChangeOutputProgress
	call, state, tx, done, err := w.beginDurableProgress(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	work, err := kernel.LockUserAnonymizePasswordChangeOutputProgress(call, tx, scope, kernel.UserAnonymizePasswordChangeOutputSelection(state.passwordSelection))
	if err != nil {
		return zero, err
	}
	return work.Current()
}

// SweepDurable commits generated password-change output erasure and its exact
// family cursor together. A stale expected predecessor never selects another
// page. A failed commit reply withholds counts and cursor; use DurableProgress
// to reconcile. The initial expected predecessor is empty. Sweep remains the
// separate compatibility API and does not advance this durable cursor.
func (w *UserAnonymizationPasswordChangeOutputWorker) SweepDurable(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, expectedAfter identity.CommandID, limit int) (passwordpg.UserAnonymizePasswordChangeOutputProgressResult, error) {
	var zero passwordpg.UserAnonymizePasswordChangeOutputProgressResult
	if limit < 1 || limit > 16 {
		return zero, identity.InvalidInputError{Field: "password_change_output_progress_limit"}
	}
	if expectedAfter != "" {
		if _, err := identity.ParseCommandID(string(expectedAfter)); err != nil {
			return zero, identity.InvalidInputError{Field: "password_change_output_progress_cursor"}
		}
	}
	call, state, tx, done, err := w.beginDurableProgress(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	result, err := state.passwordChangeOutputs.StageUserAnonymizePasswordChangeOutputProgress(call, tx, scope, state.passwordSelection, expectedAfter, limit)
	if err != nil {
		return zero, err
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if result.Held {
		return result, nil
	}
	if err := tx.Commit(call); err != nil {
		return zero, identity.UnavailableError{}
	}
	return result, nil
}

func (w *UserAnonymizationPasswordChangeOutputWorker) beginDurableProgress(ctx context.Context, tenant identity.TenantID) (context.Context, *userAnonymizationState, pgx.Tx, func(), error) {
	if w == nil {
		return nil, nil, nil, nil, identity.UnavailableError{}
	}
	call, release, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if !state.passwordChangeOutputDurable || state.passwordChangeOutputs == nil {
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
	done := func() {
		cleanup, finish := context.WithTimeout(context.WithoutCancel(call), time.Second)
		defer finish()
		defer release()
		defer cancel()
		_ = tx.Rollback(cleanup)
	}
	return call, state, tx, done, nil
}
