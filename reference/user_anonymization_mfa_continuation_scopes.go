package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationMFAContinuationScopeWorker erases retained scopes under an
// existing pending account anonymization. It does not acknowledge the MFA
// consumer or complete the account's anonymization.
type UserAnonymizationMFAContinuationScopeWorker struct{ service UserAnonymizationService }

// UserAnonymizationMFAContinuationScopes returns the explicitly selected Go
// worker. Retaining its migration history alone does not expose it.
func (f FeatureSet) UserAnonymizationMFAContinuationScopes() (*UserAnonymizationMFAContinuationScopeWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil ||
		graph.userAnonymization.mfaContinuationScopeSelection == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationMFAContinuationScopeWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep erases one bounded page (1–64). Pass an empty cursor initially and
// advance only using a committed result. After a commit error, retry from the
// last confirmed cursor; already-erased scopes are excluded from discovery.
func (w *UserAnonymizationMFAContinuationScopeWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after mfa.ContinuationID, limit uint16) (mfapg.UserAnonymizeContinuationScopePageResult, error) {
	var zero mfapg.UserAnonymizeContinuationScopePageResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	call, release, state, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer release()
	if state.mfaContinuationScopeSelection == nil {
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
	result, err := mfapg.EraseUserAnonymizeContinuationScopePage(call, tx, scope, *state.mfaContinuationScopeSelection,
		mfapg.UserAnonymizeContinuationScopePage{After: after, Limit: limit})
	if err != nil {
		switch err.(type) {
		case identity.InvalidInputError, identity.ConflictError, identity.ForbiddenError, identity.UnavailableError:
			return zero, err
		default:
			return zero, checkFailure(call, err)
		}
	}
	if err := call.Err(); err != nil {
		return zero, err
	}
	if err := tx.Commit(call); err != nil {
		return zero, identity.UnavailableError{}
	}
	return result, nil
}
