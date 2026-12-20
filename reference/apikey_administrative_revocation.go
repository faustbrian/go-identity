package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// RevokeForUser selects native administrative revocation without replacing the
// actual human actor. Native exact target authority and current actor admission
// remain mandatory, including when the target owner is suspended.
func (a *APIKeyService) RevokeForUser(ctx context.Context, r apikey.AdministrativeRevocation) (identity.CommandResult, error) {
	w, done, n, err := a.enter(ctx, r.Authentication.TenantID)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	return n.selfOnly.RevokeForUser(w, r)
}
