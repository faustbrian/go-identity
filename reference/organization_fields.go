package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// OrganizationFieldsService borrows the graph's selected original-key native
// organization owner. It adds no storage, policy or command lifecycle and is
// safe for independent concurrent requests. Selection is independent of HTTP.
type OrganizationFieldsService struct{ state *storeState }

// OrganizationFields selects the existing organization owner's typed profile.
// Construction performs no IO; calls retain initialization, exact tenant,
// cancellation and graph shutdown guards as well as native current authority.
func (f FeatureSet) OrganizationFields() (*OrganizationFieldsService, error) {
	if err := organizationSelected(f.state, false); err != nil {
		return nil, err
	}
	if f.state.features.organization.fieldsProfile == (organization.OrganizationFieldsProfile{}) {
		return nil, organization.ErrForbidden
	}
	return &OrganizationFieldsService{state: f.state}, nil
}

// CreateFields preserves the native original initiating key and selected schema.
// Matching retries recover the same command, never prepare or execute anew.
func (f *OrganizationFieldsService) CreateFields(ctx context.Context, r organization.OrganizationFieldsCreateOperationRequest, network string) (organization.StoreResult, error) {
	if f == nil {
		return organization.StoreResult{}, identity.UnavailableError{}
	}
	bounded, done, native, err := enterOrganizationFields(ctx, f.state, r.Authentication.TenantID)
	if err != nil {
		return organization.StoreResult{}, err
	}
	defer done()
	return native.operations.CreateFields(bounded, r, network)
}

// UpdateFields delegates exact-version typed replacements and field-only
// changes without changing current authorization, admission or original custody.
func (f *OrganizationFieldsService) UpdateFields(ctx context.Context, r organization.OrganizationFieldsUpdateOperationRequest, network string) (organization.StoreResult, error) {
	if f == nil {
		return organization.StoreResult{}, identity.UnavailableError{}
	}
	bounded, done, native, err := enterOrganizationFields(ctx, f.state, r.Authentication.TenantID)
	if err != nil {
		return organization.StoreResult{}, err
	}
	defer done()
	return native.operations.UpdateFields(bounded, r, network)
}

// GetOrganizationFields returns the native current output-permitted/redacted
// projection. It does not stitch membership from another read or fill defaults.
func (f *OrganizationFieldsService) GetOrganizationFields(ctx context.Context, r organization.ReadRequest) (organization.OrganizationFieldsView, error) {
	if f == nil {
		return organization.OrganizationFieldsView{}, identity.UnavailableError{}
	}
	bounded, done, native, err := enterOrganizationFields(ctx, f.state, r.Authentication.TenantID)
	if err != nil {
		return organization.OrganizationFieldsView{}, err
	}
	defer done()
	return native.operations.GetOrganizationFields(bounded, r)
}

func enterOrganizationFields(ctx context.Context, state *storeState, tenant identity.TenantID) (context.Context, func(), *organizationState, error) {
	bounded, done, native, err := enterOrganization(ctx, state, tenant, false)
	if err != nil {
		return nil, nil, nil, err
	}
	if native.fieldsProfile == (organization.OrganizationFieldsProfile{}) {
		done()
		return nil, nil, nil, organization.ErrForbidden
	}
	return bounded, done, native, nil
}

// Format prevents traversal of borrowed graph custody.
func (OrganizationFieldsService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OrganizationFieldsService(redacted)")
}

// MarshalJSON prevents serialization of graph custody.
func (OrganizationFieldsService) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText prevents serialization of graph custody.
func (OrganizationFieldsService) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
