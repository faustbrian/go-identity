package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

// SocialOAuthUnlinkConfiguration selects native password-authorized account
// unlink. HTTP optionally selects the local-only cookie route with the
// existing password verification, shared rate and session profiles. The
// optional ProviderRevocation selects exact provider endpoints for deferred
// revocation and requires dispatch of the existing unlink lifecycle event.
type SocialOAuthUnlinkConfiguration struct {
	Primary            passwordpg.AccountUnlinkPrimaryConfig
	Query              identity.UserQueryConfig
	Redact             identity.RedactFunc
	HTTP               bool
	ProviderRevocation *oauthpg.UnlinkProviderRevocationConfig
}

func composeSocialOAuthUnlink(c *SocialOAuthConfiguration, social *socialOAuthState, verification *passwordVerificationState) error {
	if c == nil || c.Unlink == nil {
		return nil
	}
	if social == nil || verification == nil || verification.native == nil {
		return identity.InvalidInputError{Field: "reference_social_unlink"}
	}
	cfg := c.Unlink
	primary, err := passwordpg.NewAccountUnlinkPrimarySource(verification.native, cfg.Primary)
	if err != nil {
		return err
	}
	social.unlink, err = oauthpg.NewUnlinkService(social.owner, primary, cfg.Query, cfg.Redact)
	if err != nil || cfg.ProviderRevocation == nil {
		return err
	}
	social.unlink, err = social.unlink.WithProviderRevocation(*cfg.ProviderRevocation)
	social.unlinkRevocation = err == nil
	return err
}

// SocialOAuthUnlinkService is the graph-guarded native unlink and recovery
// surface. It neither enlists a provider network actor nor returns tokens.
type SocialOAuthUnlinkService interface {
	Unlink(context.Context, oauthpg.UnlinkRequest) (identity.AccountUnlinkResult, error)
	Recover(context.Context, identity.AccountUnlinkRecoveryRequest) (identity.AccountUnlinkResult, error)
}

// SocialAccountUnlink returns the explicitly configured native service.
// Unselected or closed graphs deny; retrieving a handle performs no IO.
func (f FeatureSet) SocialAccountUnlink() (SocialOAuthUnlinkService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_social_unlink"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.socialOAuth == nil || s.features.socialOAuth.unlink == nil {
		return nil, identity.UnavailableError{}
	}
	return composedSocialUnlink{state: s}, nil
}

type composedSocialUnlink struct{ state *storeState }

func (f composedSocialUnlink) Unlink(ctx context.Context, r oauthpg.UnlinkRequest) (identity.AccountUnlinkResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.Change.TenantID)
	if err != nil {
		return identity.AccountUnlinkResult{}, err
	}
	defer done()
	return f.state.features.socialOAuth.unlink.Unlink(w, r)
}

func (f composedSocialUnlink) Recover(ctx context.Context, r identity.AccountUnlinkRecoveryRequest) (identity.AccountUnlinkResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return identity.AccountUnlinkResult{}, err
	}
	defer done()
	return f.state.features.socialOAuth.unlink.Recover(w, r)
}

// UnlinkAndRevokeSocialAccount commits local removal and original deferred
// provider custody through the selected native Go profile. It does not call
// the provider; the lifecycle dispatcher will do that after local commit.
func (f FeatureSet) UnlinkAndRevokeSocialAccount(ctx context.Context, r oauthpg.UnlinkRequest) (identity.AccountUnlinkResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.Change.TenantID)
	if err != nil {
		return identity.AccountUnlinkResult{}, err
	}
	defer done()
	native := f.state.features.socialOAuth
	if native == nil || !native.unlinkRevocation {
		return identity.AccountUnlinkResult{}, identity.UnavailableError{}
	}
	return native.unlink.UnlinkAndRevoke(w, r)
}

// ConsumeSocialProviderUnlink dispatches the existing unlink event alongside
// its other lifecycle consumers. It starts no polling loop. The scoped event
// envelope is revalidated against the original durable binding by the native
// owner before any provider I/O.
func (f FeatureSet) ConsumeSocialProviderUnlink(ctx context.Context, event outbox.Envelope) (oauthpg.UnlinkProviderRevocationState, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, identity.TenantID(event.Metadata["identity.tenant_id"]))
	if err != nil {
		return oauthpg.UnlinkProviderRevocationNone, err
	}
	defer done()
	native := f.state.features.socialOAuth
	if native == nil || !native.unlinkRevocation {
		return oauthpg.UnlinkProviderRevocationNone, identity.UnavailableError{}
	}
	return native.unlink.ConsumeProviderUnlink(w, event)
}

// ObserveSocialProviderUnlink reads provider settlement for the same committed
// lifecycle event without dispatching it or opening detached credentials.
func (f FeatureSet) ObserveSocialProviderUnlink(ctx context.Context, event outbox.Envelope) (oauthpg.UnlinkProviderRevocationState, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, identity.TenantID(event.Metadata["identity.tenant_id"]))
	if err != nil {
		return oauthpg.UnlinkProviderRevocationNone, err
	}
	defer done()
	native := f.state.features.socialOAuth
	if native == nil || !native.unlinkRevocation {
		return oauthpg.UnlinkProviderRevocationNone, identity.UnavailableError{}
	}
	return native.unlink.ObserveProviderUnlink(w, event)
}

// ExpireSocialProviderUnlink clears one bounded batch of expired detached
// grants in the selected tenant; it is available with retained history too.
func (f FeatureSet) ExpireSocialProviderUnlink(ctx context.Context, tenant identity.TenantID, limit int) (int64, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, tenant)
	if err != nil {
		return 0, err
	}
	defer done()
	native := f.state.features.socialOAuth
	if native == nil || !native.unlinkRevocationHistory {
		return 0, identity.UnavailableError{}
	}
	return native.owner.ExpireProviderUnlinkRevocations(w, tenant, limit)
}
