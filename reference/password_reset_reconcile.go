package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ReconcileAbandonedResetCompletions settles one bounded page (limit 1..64)
// of email-link reset completions whose lease expired with no retry, rolling
// each back to an aborted terminal; with user anonymization composed, their
// retained preparation is erased in the same write. It is available whenever
// password reset is composed and owns no background work: the deployment
// schedules it, keeping the returned page's Next cursor for the next call and
// restarting from the zero cursor once More is false.
func (w WorkerSet) ReconcileAbandonedResetCompletions(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (passwordpg.AbandonedCompletionReconcileResult, kernel.AbandonedFeaturePage, error) {
	s := w.state
	if s == nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, identity.UnavailableError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, err
	}
	defer done()
	if s.features.reset == nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, identity.UnavailableError{}
	}
	return s.features.reset.ReconcileAbandonedResetCompletions(bounded, after, limit)
}
