package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// OrganizationActiveRoleDisplayReader reads only the authenticated session's
// current member role display. It borrows the existing graph's native owner and
// lifetime, owns no policy or stores, and is safe for independent concurrent
// calls. Neither this handle nor its results grant authorization.
type OrganizationActiveRoleDisplayReader struct{ state *storeState }

// OrganizationActiveRoleDisplay explicitly selects the direct display reader
// from an organization graph with ActiveSelection enabled. Selection performs
// no I/O and enables no HTTP route. The handle can be retained before startup;
// reads require successful initialization and an open graph.
func (f FeatureSet) OrganizationActiveRoleDisplay() (*OrganizationActiveRoleDisplayReader, error) {
	if err := organizationSelected(f.state, false); err != nil {
		return nil, err
	}
	if !f.state.features.organization.activeSelection {
		return nil, organization.ErrForbidden
	}
	return &OrganizationActiveRoleDisplayReader{state: f.state}, nil
}

// GetActiveRole delegates to the existing native exact-session display owner.
// It retains graph startup, tenant, context and shutdown guards and native
// action admission. Resource scopes, Allow/Deny statements and snapshot versions
// are returned unchanged; binding-source provenance is not inferred. Use native
// CheckPermission for every actual permission decision, never this summary.
func (f *OrganizationActiveRoleDisplayReader) GetActiveRole(ctx context.Context, r organization.ActiveOrganizationReadRequest) (organization.ActiveRoleSummary, error) {
	if f == nil {
		return organization.ActiveRoleSummary{}, identity.UnavailableError{}
	}
	bounded, done, native, err := enterOrganization(ctx, f.state, r.Authentication.TenantID, false)
	if err != nil {
		return organization.ActiveRoleSummary{}, err
	}
	defer done()
	if !native.activeSelection {
		return organization.ActiveRoleSummary{}, organization.ErrForbidden
	}
	return native.operations.GetActiveRole(bounded, r)
}

// Format redacts the borrowed graph and its owning configuration.
func (OrganizationActiveRoleDisplayReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OrganizationActiveRoleDisplayReader(redacted)")
}

// MarshalJSON prevents serialization of the owning graph handle.
func (OrganizationActiveRoleDisplayReader) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText prevents serialization of the owning graph handle.
func (OrganizationActiveRoleDisplayReader) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
