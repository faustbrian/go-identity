package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ExpireAbandonedAdminPasswordSetKeys resolves one bounded page (limit 1..64)
// of keyed administrative password set requests whose command never started.
// A key past its sealed preparation deadline gets the permanent expiry fence;
// with user anonymization composed, its sealed input is erased in the same
// write. It owns no background work: the deployment schedules it, keeping the
// returned cursor and restarting from the zero cursor once More is false.
func (w WorkerSet) ExpireAbandonedAdminPasswordSetKeys(ctx context.Context, after kernel.ExpirableRequestKey, limit int) (passwordpg.AdminPasswordSetKeyExpiryResult, kernel.ExpirableRequestKeyPage, error) {
	s := w.state
	if s == nil {
		return passwordpg.AdminPasswordSetKeyExpiryResult{}, kernel.ExpirableRequestKeyPage{}, identity.UnavailableError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return passwordpg.AdminPasswordSetKeyExpiryResult{}, kernel.ExpirableRequestKeyPage{}, err
	}
	defer done()
	p := s.features.adminPasswordSet
	if p == nil || p.keyed == nil {
		return passwordpg.AdminPasswordSetKeyExpiryResult{}, kernel.ExpirableRequestKeyPage{}, identity.UnavailableError{}
	}
	return p.keyed.ExpireAbandonedAdminPasswordSetKeys(bounded, after, limit)
}
