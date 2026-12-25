package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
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
	if err := identity.CallerCause(ctx); err != nil {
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

// oauthLogoutStartFactorConsumer is the identity/oauth logout-start owner
// revoking an OAuth MFA session: the exact registered operation and owner,
// the self-owned session as record, and its single revoked event. The TOTP
// and OTP session fences admit it so the recorded factor guards the logout.
func oauthLogoutStartFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	op := kernel.OAuthLogoutStartOperation()
	return f.Operation == op && f.Contributor == kernel.OAuthLogoutStartDescriptor() && b.ValidateFor(op) == nil && b.RecordID != "" &&
		life.EventType == "session.revoked.v1" && life.EventIndex == 0 && life.BeforeVersion != 0 && life.BeforeVersion != ^uint64(0) && life.AfterVersion == life.BeforeVersion+1
}
