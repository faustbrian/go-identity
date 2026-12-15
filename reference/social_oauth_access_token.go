package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
)

// SocialOAuthAccessTokenService exposes stored-only access custody under the
// selected Reference graph lifetime. Destroy any successful result after Use.
type SocialOAuthAccessTokenService interface {
	AccessToken(context.Context, oauthpg.ProviderAccessTokenRequest) (oauth.AccessTokenResult, error)
}

// SocialProviderAccessToken returns the explicitly selected native service.
// It returns no capability when AccessTokenRate was left unset.
func (f FeatureSet) SocialProviderAccessToken() (SocialOAuthAccessTokenService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_social_access_token"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.socialOAuth == nil || s.features.socialOAuth.accessToken == nil {
		return nil, identity.UnavailableError{}
	}
	return composedProviderAccessToken{state: s}, nil
}

type composedProviderAccessToken struct{ state *storeState }

func (f composedProviderAccessToken) AccessToken(ctx context.Context, r oauthpg.ProviderAccessTokenRequest) (oauth.AccessTokenResult, error) {
	bounded, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return oauth.AccessTokenResult{}, err
	}
	defer done()
	return f.state.features.socialOAuth.accessToken.AccessToken(bounded, r)
}

type providerAccessTokenHTTP struct{ owner *oauthpg.LinkService }

func (p providerAccessTokenHTTP) AccessProviderToken(ctx context.Context, in oauthhttp.ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
	// HTTP already charged the trusted provider/IP scope. Borrow that exact
	// admission for this call instead of also charging the configured Go rate.
	owner, err := oauthpg.NewProviderAccessTokenService(p.owner, providerAccessTokenHTTPRate{input: in})
	if err != nil {
		return oauth.AccessTokenResult{}, err
	}
	return owner.AccessToken(ctx, oauthpg.ProviderAccessTokenRequest{
		Access: in.Access, TenantID: in.TenantID, Session: in.Session,
		CSRFToken: in.CSRFToken, Caller: in.Caller, Origin: in.Origin,
	})
}

type providerAccessTokenHTTPRate struct {
	input oauthhttp.ProviderAccessTokenInput
}

func (p providerAccessTokenHTTPRate) AdmitProviderAccessToken(ctx context.Context, scope oauthpg.ProviderAccessTokenRateScope) error {
	return p.input.ConsumeProviderRate(ctx, scope.TenantID, scope.UserID, scope.Account, scope.ProviderID)
}
