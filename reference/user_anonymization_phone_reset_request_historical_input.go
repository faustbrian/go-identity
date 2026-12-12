package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationPhoneResetRequestHistoricalInputWorker borrows the selected
// Reference graph for exact-original dispatch and optional bounded discovery.
// It does not expose a route, schedule work or acknowledge Password cleanup.
type UserAnonymizationPhoneResetRequestHistoricalInputWorker struct{ service UserAnonymizationService }

// UserAnonymizationPhoneResetRequestHistoricalInputs returns the worker only
// when dispatch is explicitly selected. Retaining history is insufficient.
func (f FeatureSet) UserAnonymizationPhoneResetRequestHistoricalInputs() (*UserAnonymizationPhoneResetRequestHistoricalInputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil || graph.userAnonymization.phoneResetHistoricalInputs == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationPhoneResetRequestHistoricalInputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Observe returns authenticated, unclaimed pre-cutoff originals for one exact
// admitted subject. Start at the zero cursor and finish or retry each original
// with Retire before advancing Next. More can be true even with zero matches.
// A hold exposes no progress. The transaction closes before any retirement;
// restart with the zero cursor after a process restart. Exhaustion is not
// Password acknowledgement, and this method is unavailable in exact-only mode.
func (w *UserAnonymizationPhoneResetRequestHistoricalInputWorker) Observe(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after kernel.UserAnonymizePhoneResetRequestHistoricalInputCursor, limit int) (kernel.UserAnonymizePhoneResetRequestHistoricalInputPage, error) {
	var zero kernel.UserAnonymizePhoneResetRequestHistoricalInputPage
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	if limit < 1 || limit > 16 {
		return zero, identity.InvalidInputError{Field: "phone_reset_request_historical_input_limit"}
	}
	call, release, state, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer release()
	if !state.phoneResetHistoricalDiscovery || state.phoneResetHistoricalInputs == nil {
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
	return state.phoneResetHistoricalInputs.ObserveHistoricalResetRequestInputs(call, tx, scope, kernel.UserAnonymizePhoneResetRequestInputSelection(state.passwordSelection), after, limit)
}

// Retire checks the current Password admission and retires one authenticated
// original in a fresh bounded primary transaction. Staged means the native
// retirement and input erasure committed, or their exact original commit was
// recovered. Held and Other change nothing. Retry an uncertain commit with the
// same scope and original. No Password acknowledgement or account status changes.
func (w *UserAnonymizationPhoneResetRequestHistoricalInputWorker) Retire(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) (kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirement, error) {
	if w == nil {
		return 0, identity.UnavailableError{}
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		return 0, identity.InvalidInputError{Field: "phone_reset_request_historical_input_original"}
	}
	call, release, state, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return 0, err
	}
	defer release()
	if state.phoneResetHistoricalInputs == nil {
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
	result, err := state.phoneResetHistoricalInputs.StageHistoricalResetRequestInputRetirement(call, tx, scope, kernel.UserAnonymizePhoneResetRequestInputSelection(state.passwordSelection), original)
	if err != nil {
		return 0, err
	}
	if err := call.Err(); err != nil {
		return 0, err
	}
	switch result {
	case kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementOther, kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementHeld:
		return result, nil
	case kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged:
		if err := tx.Commit(call); err != nil {
			return 0, identity.UnavailableError{}
		}
		return result, nil
	default:
		return 0, identity.UnavailableError{}
	}
}

func (c *UserAnonymizationConfiguration) phoneResetHistoricalInputHistorySelected() bool {
	return c != nil && (c.EnablePhonePasswordResetRequestHistoricalInputRetirement || c.RetainPhonePasswordResetRequestHistoricalInputRetirementHistory ||
		c.phoneResetModernInputHistorySelected() || c.phoneResetHistoricalDiscoveryHistorySelected())
}

func (c *UserAnonymizationConfiguration) phoneResetHistoricalDiscoveryHistorySelected() bool {
	return c != nil && (c.EnablePhonePasswordResetRequestHistoricalInputDiscovery || c.RetainPhonePasswordResetRequestHistoricalInputDiscoveryHistory)
}

func (c *UserAnonymizationConfiguration) phoneResetModernInputHistorySelected() bool {
	return c != nil && (c.EnablePhonePasswordResetRequestModernInputRetirement || c.RetainPhonePasswordResetRequestModernInputRetirementHistory)
}

func validatePhoneResetHistoricalInputSelection(c StoreConfiguration) error {
	if n := c.UserAnonymization; n != nil && n.EnablePhonePasswordResetRequestHistoricalInputDiscovery && !n.EnablePhonePasswordResetRequestHistoricalInputRetirement {
		return identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_request_historical_discovery"}
	}
	if c.UserAnonymization.phoneResetHistoricalInputHistorySelected() && (c.PhonePasswordReset == nil || !c.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance) {
		return identity.InvalidInputError{Field: "reference_user_anonymization_phone_reset_request_historical_input"}
	}
	return nil
}
