package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// RevokeLegacyForUser borrows only the explicitly selected native imported
// USER administrator revoker after graph startup, tenant and lifetime admission.
// Original actor/target/configuration permissions remain mandatory. It never
// falls back to another profile, transfers ownership or accepts digest material.
func (a *APIKeyService) RevokeLegacyForUser(ctx context.Context, r apikey.AdministrativeRevocation) (identity.CommandResult, error) {
	call, done, n, err := a.enter(ctx, r.Authentication.TenantID)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	if n.legacyAdministrator == nil {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	return n.legacyAdministrator.RevokeForUser(call, r)
}
