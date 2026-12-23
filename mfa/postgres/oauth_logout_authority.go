package mfapostgres

import (
	"context"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// RequireOAuthLogoutStartFactors retains the original identity/oauth session's
// known-empty factor generation only for the exact kernel-admitted
// identity.oauth.logout-start self revocation. Call it in Apply and final
// checks and return every error to abort Work. It never adopts a newer
// generation or creates a factor, proof or authentication lease; directory,
// linked credential, policy and session fences remain mandatory.
func RequireOAuthLogoutStartFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	spec, version, err := oauthSessionFactors(record)
	if err != nil {
		return err
	}
	if err := w.RequireOAuthLogoutStartScope(ctx, owner, spec.TenantID, spec.UserID, spec.SessionID, spec.Version); err != nil {
		return err
	}
	binding, _, _, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	_, err = readKnownEmptyFactors(ctx, w, binding, spec.UserID, version)
	return err
}
