package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ListTeamDirectory selects scoped team.list paging through the original native
// manager owner, after graph tenant/initialization/cancellation/lifetime guards.
// It enables no HTTP route and leaves legacy raw ListTeams unchanged.
func (f *OrganizationService) ListTeamDirectory(ctx context.Context, r organization.TeamDirectoryRequest) (organization.TeamDirectoryPage, error) {
	if f == nil {
		return organization.TeamDirectoryPage{}, identity.UnavailableError{}
	}
	w, done, n, err := enterOrganization(ctx, f.state, r.Authentication.TenantID, false)
	if err != nil {
		return organization.TeamDirectoryPage{}, err
	}
	defer done()
	if n.teamsNative == nil {
		return organization.TeamDirectoryPage{}, identity.UnavailableError{}
	}
	return n.operations.ListTeamDirectory(w, r)
}
