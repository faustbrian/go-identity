package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ListMyTeamDirectory selects scoped team.list-mine through the original native
// current-member/own-binding owner, after graph tenant and lifetime admission.
// Static management roles do not confer global own-team visibility. This method
// enables no HTTP route and leaves legacy raw ListMyTeams unchanged.
func (f *OrganizationService) ListMyTeamDirectory(ctx context.Context, r organization.MyTeamDirectoryRequest) (organization.MyTeamDirectoryPage, error) {
	if f == nil {
		return organization.MyTeamDirectoryPage{}, identity.UnavailableError{}
	}
	w, done, n, err := enterOrganization(ctx, f.state, r.Authentication.TenantID, false)
	if err != nil {
		return organization.MyTeamDirectoryPage{}, err
	}
	defer done()
	if n.teamsNative == nil {
		return organization.MyTeamDirectoryPage{}, identity.UnavailableError{}
	}
	return n.operations.ListMyTeamDirectory(w, r)
}
