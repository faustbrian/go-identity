package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
)

// SocialOAuthRefreshService exposes native refresh under Reference lifetime
// ownership. It returns metadata and never exposes provider credentials.
type SocialOAuthRefreshService interface {
	Refresh(context.Context, oauthpg.ProviderRefreshRequest) (oauthpg.ProviderRefreshResult, error)
}

// SocialProviderRefresh returns the independently selected native service.
// An unselected or closed graph never exposes the handle.
func (f FeatureSet) SocialProviderRefresh() (SocialOAuthRefreshService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_social_refresh"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.socialOAuth == nil || s.features.socialOAuth.refresh == nil {
		return nil, identity.UnavailableError{}
	}
	return composedProviderRefresh{state: s}, nil
}

type composedProviderRefresh struct{ state *storeState }

func (f composedProviderRefresh) Refresh(ctx context.Context, r oauthpg.ProviderRefreshRequest) (oauthpg.ProviderRefreshResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return oauthpg.ProviderRefreshResult{}, err
	}
	defer done()
	return f.state.features.socialOAuth.refresh.Refresh(w, r)
}

type providerRefreshHTTP struct {
	owner *oauthpg.ProviderRefreshService
}

func (p providerRefreshHTTP) RefreshProvider(ctx context.Context, in oauthhttp.ProviderRefreshInput) (oauthhttp.ProviderRefreshResult, error) {
	result, err := p.owner.Refresh(ctx, oauthpg.ProviderRefreshRequest(in))
	return oauthhttp.ProviderRefreshResult(result), err
}
