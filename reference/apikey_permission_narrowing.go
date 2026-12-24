package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

// NarrowAPIKeyPermissions runs one page of the selected API-key permission
// narrowing sweep: it narrows the stored grant of every active key after the
// cursor whose grant exceeds its owner's current permission policy, each as
// its own command, and returns the next cursor. Run it on a bounded schedule,
// passing each Next back until Done, then start again from the zero cursor;
// convergence after a policy or role change is at most one interval times
// the number of pages. Failed keys are listed and re-decided next sweep.
func (w WorkerSet) NarrowAPIKeyPermissions(ctx context.Context, after apikeypg.PermissionNarrowingCursor, limit int) (apikeypg.PermissionNarrowingPage, error) {
	work, done, err := w.state.enterFeature(ctx, true)
	if err != nil {
		return apikeypg.PermissionNarrowingPage{}, err
	}
	defer done()
	owner := w.state.features.apiKeyStorage()
	if owner == nil || owner.narrowing == nil {
		return apikeypg.PermissionNarrowingPage{}, identity.InvalidInputError{Field: "reference_api_key_permission_narrowing"}
	}
	return owner.narrowing.NarrowStalePermissions(work, after, limit)
}
