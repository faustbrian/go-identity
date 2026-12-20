package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ListRoleDirectory exposes immutable static/dynamic provenance through the
// original current-manager owner. It adds no HTTP route or permission grant.
// Static-only compositions do not require a custom-role migration or owner.
func (f *OrganizationService) ListRoleDirectory(ctx context.Context, r organization.RoleDirectoryRequest) (organization.RoleDirectoryPage, error) {
	if f == nil {
		return organization.RoleDirectoryPage{}, identity.UnavailableError{}
	}
	w, done, n, err := enterOrganization(ctx, f.state, r.Authentication.TenantID, false)
	if err != nil {
		return organization.RoleDirectoryPage{}, err
	}
	defer done()
	return n.operations.ListRoleDirectory(w, r)
}
