package passwordpostgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// AbandonedCompletionReconcileResult counts one page of a reconciliation
// pass. Settled commands ended aborted (with EraseAbortedPasswordPreparations
// their retained preparation is erased in the same write); InProgress ones
// held a live lease again; Refused ones stay unchanged.
type AbandonedCompletionReconcileResult struct {
	Settled, InProgress, Refused int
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
		switch {
		case err != nil:
			out.Refused++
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
