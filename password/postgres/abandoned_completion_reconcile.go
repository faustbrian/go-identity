package passwordpostgres

import (
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// AbandonedCompletionReconcileResult counts one page of a reconciliation
// pass. Settled commands ended aborted (with EraseAbortedPasswordPreparations
// their retained preparation is erased in the same write); InProgress ones
// held a live lease again. Unsettleable ones were refused with a typed
// error (a would-be new commit, a scope or plan that is not this
// registration's, or a registry admission or missing owner this
// coordinator decides) and stay unchanged; a registration refusal can
// settle on a later pass once a rolling upgrade registers the owner.
// Contended ones failed with anything else: lock contention or a transient
// error, but also a completion with no attached plan that kept no
// declaration (prepared without kernel RetainResetCompletionDeclarations),
// which a later pass will not settle.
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
	return reconcileAbandonedCompletions(ctx, s.pool, s.config().Repository.MaximumDuration, sharedAbandonedCoordinator(coordinator),
		kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: resetOperation()}, after, limit)
}

// abandonedCoordinatorFor returns the recovery coordinator for one selected
// original, in the page's transaction. An owner whose contributors need the
// original caller rebuilds one from kernel.ReadAbandonedFeatureBinding; an
// InProgressError counts the command as InProgress, a typed refusal as
// Unsettleable and any other error as Contended.
type abandonedCoordinatorFor func(context.Context, pgx.Tx, identity.CommandID) (*kernel.Coordinator, error)

// sharedAbandonedCoordinator serves every original with one coordinator.
func sharedAbandonedCoordinator(coordinator *kernel.Coordinator) abandonedCoordinatorFor {
	return func(context.Context, pgx.Tx, identity.CommandID) (*kernel.Coordinator, error) {
		if coordinator == nil {
			return nil, password.ErrPasswordWork
		}
		return coordinator, nil
	}
}

func reconcileAbandonedCompletions(ctx context.Context, pool *database.Pool, maximum time.Duration, coordinatorFor abandonedCoordinatorFor, feature kernel.FeatureRegistration, after kernel.AbandonedFeatureCursor, limit int) (out AbandonedCompletionReconcileResult, page kernel.AbandonedFeaturePage, err error) {
	if pool == nil || coordinatorFor == nil || maximum <= 0 || limit < 1 || limit > 64 {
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
		recovered, err := reconcileAbandonedCompletion(ctx, call, tx, original, coordinatorFor, feature)
		var conflict identity.ConflictError
		var forbidden identity.ForbiddenError
		var invalid identity.InvalidInputError
		var running identity.InProgressError
		switch {
		case errors.As(err, &running):
			out.InProgress++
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

// reconcileAbandonedCompletion resolves and recovers one original in its own
// savepoint, so a failed resolver read or recovery rolls back only that
// original and the page transaction stays usable for the rest.
func reconcileAbandonedCompletion(ctx, call context.Context, tx pgx.Tx, original identity.CommandID, coordinatorFor abandonedCoordinatorFor, feature kernel.FeatureRegistration) (kernel.AbandonedFeatureRecovery, error) {
	nested, err := tx.Begin(call)
	if err != nil {
		return kernel.AbandonedFeatureRecovery{}, readerFailure(call)
	}
	coordinator, err := coordinatorFor(call, nested, original)
	if err == nil && coordinator == nil {
		err = password.ErrPasswordWork
	}
	var recovered kernel.AbandonedFeatureRecovery
	if err == nil {
		recovered, err = coordinator.RecoverAbandonedFeatureCommand(call, nested, original, feature)
	}
	if err != nil {
		//glippy:ignore context/no-background -- roll back the original's savepoint even after caller cancellation.
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer stop()
		if rollbackErr := nested.Rollback(release); rollbackErr != nil {
			return kernel.AbandonedFeatureRecovery{}, readerFailure(release)
		}
		return kernel.AbandonedFeatureRecovery{}, err
	}
	if err := nested.Commit(call); err != nil {
		return kernel.AbandonedFeatureRecovery{}, readerFailure(call)
	}
	return recovered, nil
}
