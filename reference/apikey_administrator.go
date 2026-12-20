package reference

import (
	"context"

	"github.com/faustbrian/go-identity/apikey"
)

// GetForUser explicitly selects native administrator safe metadata admission.
// The target cannot replace the actual human; native current target/configuration
// permissions and owner status remain mandatory after graph lifetime checks.
func (a *APIKeyService) GetForUser(ctx context.Context, r apikey.AdministrativeGetRequest) (apikey.GetResult, error) {
	w, done, n, err := a.enter(ctx, r.Authentication.TenantID)
	if err != nil {
		return apikey.GetResult{}, err
	}
	defer done()
	return n.selfOnly.GetForUser(w, r)
}

// ListForUser returns a native bounded administrator-to-user metadata page.
// MetadataPaging and its owned indexes are required. No cursor bypasses graph
// lifetime, tenant, current human, target owner or exact native policy admission.
func (a *APIKeyService) ListForUser(ctx context.Context, r apikey.AdministrativeListRequest) (apikey.ListResult, error) {
	w, done, n, err := a.enter(ctx, r.Authentication.TenantID)
	if err != nil {
		return apikey.ListResult{}, err
	}
	defer done()
	return n.selfOnly.ListForUser(w, r)
}
