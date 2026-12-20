package reference

import (
	"context"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// GetActiveMember reads only this authenticated session's selected membership.
// Organization.ActiveSelection must be selected; it never enables HTTP itself.
func (f *OrganizationService) GetActiveMember(ctx context.Context, r organization.ActiveOrganizationReadRequest) (organization.ActiveMemberView, error) {
	if f == nil {
		return organization.ActiveMemberView{}, identity.UnavailableError{}
	}
	w, done, n, err := enterOrganization(ctx, f.state, r.Authentication.TenantID, false)
	if err != nil {
		return organization.ActiveMemberView{}, err
	}
	defer done()
	if !n.activeSelection {
		return organization.ActiveMemberView{}, organization.ErrForbidden
	}
	return n.operations.GetActiveMember(w, r)
}
