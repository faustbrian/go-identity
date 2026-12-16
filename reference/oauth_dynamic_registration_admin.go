package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// OAuthDynamicRegistrationAdmin borrows the explicitly selected issuer's native
// registration owner for trusted in-process provisioning. It exposes no token
// material and mounts no HTTP administration route.
type OAuthDynamicRegistrationAdmin struct{ state *storeState }

// OAuthDynamicRegistrationAdministration returns administration only for an
// explicitly selected RFC 7591 profile. It is available before Initialize so an
// operator can provision the configured token before readiness checks it.
// Unselected or closed graphs return identity.UnavailableError.
func (f FeatureSet) OAuthDynamicRegistrationAdministration() (*OAuthDynamicRegistrationAdmin, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed ||
		f.state.features.oauthConfidentialOIDC == nil || f.state.features.oauthConfidentialOIDC.registration == nil {
		return nil, identity.UnavailableError{}
	}
	return &OAuthDynamicRegistrationAdmin{state: f.state}, nil
}

// BootstrapInitialAccessToken explicitly provisions only the original configured
// token through the selected native PostgreSQL owner. The native owner validates
// expiry, preserves identical retries, rejects changed custody and never renews
// consumed tokens. Calls share the graph's bounded context and shutdown lifetime;
// initialization is deliberately not required. Native errors propagate unchanged.
func (a *OAuthDynamicRegistrationAdmin) BootstrapInitialAccessToken(ctx context.Context, expiresAt time.Time) error {
	if a == nil || a.state == nil {
		return identity.UnavailableError{}
	}
	work, done, err := a.state.enterFeature(ctx, false)
	if err != nil {
		return err
	}
	defer done()
	issuer := a.state.features.oauthConfidentialOIDC
	if issuer == nil || issuer.registration == nil || issuer.registration.bootstrap == nil {
		return identity.UnavailableError{}
	}
	return issuer.registration.bootstrap(work, expiresAt)
}
