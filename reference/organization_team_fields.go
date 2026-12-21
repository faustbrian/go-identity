package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// OrganizationTeamFieldsService borrows the graph's selected original-key native
// team owner. It adds no storage, policy or command lifecycle and is
// safe for independent concurrent requests. Selection is independent of HTTP.
type OrganizationTeamFieldsService struct{ state *storeState }

// OrganizationTeamFields selects the existing native team's typed profile.
// Construction performs no IO; calls retain initialization, exact tenant,
// cancellation and graph shutdown guards as well as native current authority.
func (f FeatureSet) OrganizationTeamFields() (*OrganizationTeamFieldsService, error) {
	if err := organizationSelected(f.state, false); err != nil {
		return nil, err
	}
	if f.state.features.organization.teamFieldsProfile == (organization.TeamFieldsProfile{}) {
		return nil, organization.ErrForbidden
	}
	return &OrganizationTeamFieldsService{state: f.state}, nil
}

// CreateTeamFields preserves the native original initiating key and selected schema.
// Matching retries recover the same command, never prepare or execute anew.
func (f *OrganizationTeamFieldsService) CreateTeamFields(ctx context.Context, r organization.TeamFieldsCreateOperationRequest, network string) (organization.StoreResult, error) {
	if f == nil {
		return organization.StoreResult{}, identity.UnavailableError{}
	}
	bounded, done, native, err := enterOrganizationTeamFields(ctx, f.state, r.Authentication.TenantID)
	if err != nil {
		return organization.StoreResult{}, err
	}
	defer done()
	return native.operations.CreateTeamFields(bounded, r, network)
}

// UpdateTeamFields delegates exact-version typed replacements and field-only
// changes without changing current authorization, admission or original custody.
func (f *OrganizationTeamFieldsService) UpdateTeamFields(ctx context.Context, r organization.TeamFieldsUpdateOperationRequest, network string) (organization.StoreResult, error) {
	if f == nil {
		return organization.StoreResult{}, identity.UnavailableError{}
	}
	bounded, done, native, err := enterOrganizationTeamFields(ctx, f.state, r.Authentication.TenantID)
	if err != nil {
		return organization.StoreResult{}, err
	}
	defer done()
	return native.operations.UpdateTeamFields(bounded, r, network)
}

// GetTeamFields returns the native current output-permitted/redacted
// projection. It does not stitch membership from another read or fill defaults.
func (f *OrganizationTeamFieldsService) GetTeamFields(ctx context.Context, r organization.TeamReadRequest) (organization.TeamFieldsView, error) {
	if f == nil {
		return organization.TeamFieldsView{}, identity.UnavailableError{}
	}
	bounded, done, native, err := enterOrganizationTeamFields(ctx, f.state, r.Authentication.TenantID)
	if err != nil {
		return organization.TeamFieldsView{}, err
	}
	defer done()
	return native.operations.GetTeamFields(bounded, r)
}

func enterOrganizationTeamFields(ctx context.Context, state *storeState, tenant identity.TenantID) (context.Context, func(), *organizationState, error) {
	bounded, done, native, err := enterOrganization(ctx, state, tenant, false)
	if err != nil {
		return nil, nil, nil, err
	}
	if native.teamFieldsProfile == (organization.TeamFieldsProfile{}) {
		done()
		return nil, nil, nil, organization.ErrForbidden
	}
	return bounded, done, native, nil
}

// Format prevents traversal of borrowed graph custody.
func (OrganizationTeamFieldsService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OrganizationTeamFieldsService(redacted)")
}

// MarshalJSON prevents serialization of graph custody.
func (OrganizationTeamFieldsService) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText prevents serialization of graph custody.
func (OrganizationTeamFieldsService) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
