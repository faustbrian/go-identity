package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ListMemberDirectory selects the unfiltered scoped member page through the
// original native member/policy owner after graph tenant/lifetime admission.
// It adds no PII join, owner-only requirement, HTTP route or default selection.
func (f *OrganizationService) ListMemberDirectory(ctx context.Context, r organization.MemberDirectoryRequest) (organization.MemberDirectoryPage, error) {
	if f == nil {
		return organization.MemberDirectoryPage{}, identity.UnavailableError{}
	}
	w, done, n, err := enterOrganization(ctx, f.state, r.Authentication.TenantID, false)
	if err != nil {
		return organization.MemberDirectoryPage{}, err
	}
	defer done()
	return n.operations.ListMemberDirectory(w, r)
}
