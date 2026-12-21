package reference

import (
	"context"

	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ObserveOrganizationSourceAuthority reads current native authority for an
// already authenticated modern or selected legacy organization root. The
// organization profile must be selected. This performs no bearer verification,
// quota debit or human authentication; it retains graph lifetime/tenant guards.
func (a *APIKeyService) ObserveOrganizationSourceAuthority(ctx context.Context, binding apikey.OrganizationSourceAuthorityBinding) (apikey.OrganizationSourceAuthorityObservation, error) {
	w, done, n, err := a.enter(ctx, binding.Owner.Spec().TenantID)
	if err != nil {
		return apikey.OrganizationSourceAuthorityObservation{}, err
	}
	defer done()
	if !n.organization {
		return apikey.OrganizationSourceAuthorityObservation{}, apikey.ErrDenied
	}
	return n.native.ObserveOrganizationSourceAuthority(w, binding)
}

// RequireOrganizationSourceAuthority fences a prior native observation inside
// the invoking contributor's existing Work, including at final commit. It
// creates no transaction or authority. The native owner enforces the exact
// nonhuman API-key actor, tenant, root, organization and original deadlines.
func (a *APIKeyService) RequireOrganizationSourceAuthority(ctx context.Context, work kernel.Work, participant kernel.FeatureExecutionContributor, observed apikey.OrganizationSourceAuthorityObservation) error {
	w, done, n, err := a.enter(ctx, observed.Binding.Owner.Spec().TenantID)
	if err != nil {
		return err
	}
	defer done()
	if !n.organization {
		return apikey.ErrDenied
	}
	return n.native.RequireOrganizationSourceAuthority(w, work, participant, observed)
}
