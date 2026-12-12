package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// DurableProgress reads this phone reset-request family's committed cursor
// under the original pending admission. A current hold hides progress. After a
// lost commit reply, read fresh progress before choosing a retry predecessor.
// Exhaustion neither acknowledges Password nor closes the account.
func (w *UserAnonymizationPhoneResetRequestOutputWorker) DurableProgress(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.UserAnonymizePhoneResetRequestOutputProgress, error) {
	var zero kernel.UserAnonymizePhoneResetRequestOutputProgress
	call, state, tx, done, err := w.beginDurableProgress(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	work, err := kernel.LockUserAnonymizePhoneResetRequestOutputProgress(call, tx, scope, kernel.UserAnonymizePhoneResetRequestOutputSelection(state.passwordSelection))
	if err != nil {
		return zero, err
	}
	return work.Current()
}

// SweepDurable commits generated phone reset-request output erasure and its
// exact family cursor together for at most 32 originals within five seconds.
// The native request owner retains C-collation text cursor ordering. A stale
// expected predecessor never selects the next page. A failed commit reply
// withholds counts and cursor; reconcile with DurableProgress. Start with an
// empty predecessor. The compatibility Sweep never advances this progress.
// No input, delivery, completion/email output, original receipt, Password
// acknowledgement or account status is changed.
func (w *UserAnonymizationPhoneResetRequestOutputWorker) SweepDurable(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, expectedAfter identity.CommandID, limit int) (passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult, error) {
	var zero passwordpg.UserAnonymizePhoneResetRequestOutputProgressResult
	if limit < 1 || limit > 32 {
		return zero, identity.InvalidInputError{Field: "phone_reset_request_output_progress_limit"}
	}
	if expectedAfter != "" {
		if _, err := identity.ParseCommandID(string(expectedAfter)); err != nil {
			return zero, identity.InvalidInputError{Field: "phone_reset_request_output_progress_cursor"}
		}
	}
	call, state, tx, done, err := w.beginDurableProgress(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	result, err := state.phoneResetRequestOutputs.StageUserAnonymizePhoneResetRequestOutputProgress(call, tx, scope, state.passwordSelection, expectedAfter, limit)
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

func (w *UserAnonymizationPhoneResetRequestOutputWorker) beginDurableProgress(ctx context.Context, tenant identity.TenantID) (context.Context, *userAnonymizationState, pgx.Tx, func(), error) {
	if w == nil {
		return nil, nil, nil, nil, identity.UnavailableError{}
	}
	call, release, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if !state.phoneResetRequestOutputDurable || state.phoneResetRequestOutputs == nil {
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
