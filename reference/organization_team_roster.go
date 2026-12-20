package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ListTeamRoster selects the native scoped roster without changing raw team
// readers or enabling an HTTP route. Graph tenant, initialization, cancellation
// and lifetime guards precede the original current authority/policy owner.
func (f *OrganizationService) ListTeamRoster(ctx context.Context, r organization.TeamRosterRequest) (organization.TeamRosterPage, error) {
	if f == nil {
		return organization.TeamRosterPage{}, identity.UnavailableError{}
	}
	w, done, n, err := enterOrganization(ctx, f.state, r.Authentication.TenantID, false)
	if err != nil {
		return organization.TeamRosterPage{}, err
	}
	defer done()
	if n.teamsNative == nil {
		return organization.TeamRosterPage{}, identity.UnavailableError{}
	}
	return n.operations.ListTeamRoster(w, r)
}
