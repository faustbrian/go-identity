package passwordpostgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// AbandonedCompletionReconcileResult counts one page of a reconciliation
// pass. Settled commands ended aborted (with EraseAbortedPasswordPreparations
// their retained preparation is erased in the same write); InProgress ones
// held a live lease again. Unsettleable ones were refused with a typed
// error (a would-be new commit, a scope or plan that is not this
// registration's) and stay unchanged. Contended ones failed with anything
// else: lock contention or a transient error, but also refusals kernel
// recovery reports as unavailable, such as a command with no attached plan
// or a registry admission mismatch, which a later pass will not settle.
type AbandonedCompletionReconcileResult struct {
	Settled, InProgress, Contended, Unsettleable int
}

// ReconcileAbandonedResetCompletions settles one bounded page (limit 1..64)
// of email-link reset completions whose lease expired with no retry,
// resuming after the cursor, in one transaction. It is for a trusted worker
// only. Keep the returned cursor for the next call and restart from the
// zero cursor once More is false.
func (s *ResetService) ReconcileAbandonedResetCompletions(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (AbandonedCompletionReconcileResult, kernel.AbandonedFeaturePage, error) {
	if ctx == nil || s == nil || s.config == nil {
		return AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, password.ErrPasswordWork
	}
	phase := &resetCompletionPhase{}
	coordinator, _, err := s.completionCoordinator(phase)
	if err != nil {
		return AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, err
	}
	return reconcileAbandonedCompletions(ctx, s.pool, s.config().Repository.MaximumDuration, coordinator,
		kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: resetOperation()}, after, limit)
}

func reconcileAbandonedCompletions(ctx context.Context, pool *database.Pool, maximum time.Duration, coordinator *kernel.Coordinator, feature kernel.FeatureRegistration, after kernel.AbandonedFeatureCursor, limit int) (out AbandonedCompletionReconcileResult, page kernel.AbandonedFeaturePage, err error) {
	if pool == nil || coordinator == nil || maximum <= 0 || limit < 1 || limit > 64 {
		return out, page, password.ErrPasswordWork
	}
	call, cancel := context.WithTimeout(ctx, maximum)
	defer cancel()
	tx, err := pool.Raw().Begin(call)
	if err != nil {
		return out, page, readerFailure(call)
	}
	defer func() {
		//glippy:ignore context/no-background -- release the reconcile transaction even after caller cancellation.
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	page, err = kernel.SelectAbandonedFeatureCommands(call, tx, feature.Operation.OperationID, after, limit)
	if err != nil {
		return out, kernel.AbandonedFeaturePage{}, err
	}
	for _, original := range page.Originals {
		recovered, err := coordinator.RecoverAbandonedFeatureCommand(call, tx, original, feature)
		var conflict identity.ConflictError
		var forbidden identity.ForbiddenError
		var invalid identity.InvalidInputError
		switch {
		case errors.As(err, &conflict) || errors.As(err, &forbidden) || errors.As(err, &invalid):
			out.Unsettleable++
		case err != nil:
			out.Contended++
		case recovered.InProgress:
			out.InProgress++
		case recovered.Settled:
			out.Settled++
		}
	}
	if err := tx.Commit(call); err != nil {
		return AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, readerFailure(call)
	}
	return out, page, nil
}
