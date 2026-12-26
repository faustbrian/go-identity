package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ReconcileAbandonedAdminPasswordSets settles one bounded page (limit 1..64)
// of administrative password sets whose lease expired with no retry, rolling
// each back to an aborted terminal. It is available whenever administrative
// password set is composed and owns no background work: the deployment
// schedules it, keeping the returned page's Next cursor and restarting from
// the zero cursor once More is false.
func (w WorkerSet) ReconcileAbandonedAdminPasswordSets(ctx context.Context, after kernel.AbandonedFeatureCursor, limit int) (passwordpg.AbandonedCompletionReconcileResult, kernel.AbandonedFeaturePage, error) {
	s := w.state
	if s == nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, identity.UnavailableError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, err
	}
	defer done()
	p := s.features.adminPasswordSet
	if p == nil || p.keyed == nil {
		return passwordpg.AbandonedCompletionReconcileResult{}, kernel.AbandonedFeaturePage{}, identity.UnavailableError{}
	}
	return p.keyed.ReconcileAbandonedAdminPasswordSets(bounded, after, limit)
}
