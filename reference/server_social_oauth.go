package reference

import (
	"net/http"
	"net/url"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
)

func (s *Server) socialOAuthFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.socialOAuth == nil || f.socialOAuth.http == nil {
		return nil, nil
	}
	n := f.socialOAuth
	if f.session == nil || s.state.httpRate == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_social_oauth"}
	}
	config := oauthhttp.Config{Network: network, Provider: n.profile, Start: n.owner, Callback: n.owner, Sessions: f.session.reader, Rate: s.state.httpRate.limiter, Cookie: f.session.config.Cookie, Origin: identityhttp.Origin(n.origin), CallbackAllowlist: n.callbacks, PolicyRevision: n.version, Now: time.Now, MaximumDuration: n.duration}
	config.OAuth2 = n.oauth2
	// A form_post provider's shared callback only completes explicit links
	// whose provider form the form-post callback sealed.
	formPost := n.profile.ResponseMode == "form_post"
	if n.signin != nil && n.http.Callback && !formPost {
		if f.httpPreAuth == nil || f.httpPreAuth.device == nil {
			return nil, identity.InvalidInputError{Field: "reference_http_social_signin"}
		}
		config.Signin = &oauthhttp.SigninCallbackConfig{Operations: n.owner, Source: n.signin.start, Complete: n.signin.complete, FlowCookie: n.signin.flowCookie, Device: *f.httpPreAuth.device, CSRFCookie: n.signin.csrfCookie, Audience: n.signin.audience}
		if n.signin.signup != nil {
			config.Signin.Source, config.Signin.Complete = n.signin.signup, n.signin.signup
		}
		if n.http.Popup {
			config.Signin.Popup = n.signin.complete
		}
		config.Signin.MFAHandoff = n.signin.totp != nil
	}
	var selection oauthhttp.FeatureConfig
	if n.http.LinkStart {
		linkStart := config
		linkStart.LinkTokenMode = n.http.LinkToken
		selection.LinkStart = &linkStart
	}
	if n.http.LinkToken {
		selection.LinkToken = &oauthhttp.LinkTokenConfig{Network: network, Provider: n.profile, Source: n.owner, Complete: n.owner, Rate: s.state.httpRate.limiter, Cookie: f.session.config.Cookie, Origin: identityhttp.Origin(n.origin), CallbackAllowlist: n.callbacks, Now: time.Now, MaximumDuration: n.duration}
	}
	if n.http.Callback {
		callback := config
		if formPost {
			callback.Callback, callback.FormPostLink = nil, n.owner
		}
		selection.Callback = &callback
	}
	if n.http.SigninStart {
		if n.signin == nil || f.httpPreAuth == nil || f.httpPreAuth.device == nil {
			return nil, identity.InvalidInputError{Field: "reference_http_social_signin"}
		}
		selection.SigninStart = &oauthhttp.SigninStartConfig{Network: network, Provider: n.profile, OAuth2: n.oauth2, Start: n.signin.start, Rate: s.state.httpRate.limiter, FlowCookie: n.signin.flowCookie, Device: *f.httpPreAuth.device, Origin: identityhttp.Origin(n.origin), CallbackAllowlist: n.callbacks, Lifetime: f.httpPreAuth.lifetime, ActorID: n.signin.actor, PolicyRevision: n.version, Now: time.Now, MaximumDuration: n.duration}
		if n.signin.signup != nil {
			selection.SigninStart.Start = n.signin.signup
		}
		if n.http.SigninToken {
			if n.signin.signup != nil {
				return nil, identity.InvalidInputError{Field: "reference_http_social_signin_token"}
			}
			selection.SigninStart.TokenMode = true
			selection.SigninToken = &oauthhttp.SigninTokenConfig{Network: network, Provider: n.profile, Source: n.signin.start, Complete: n.signin.complete, Rate: s.state.httpRate.limiter, Cookie: f.session.config.Cookie, FlowCookie: n.signin.flowCookie, Device: *f.httpPreAuth.device, CSRFCookie: n.signin.csrfCookie, Origin: identityhttp.Origin(n.origin), CallbackAllowlist: n.callbacks, Audience: n.signin.audience, Now: time.Now, MaximumDuration: n.duration, MFA: n.signin.totp != nil}
		}
		if n.http.FormPost {
			var complete oauth.FormPostSignin = n.signin.complete
			if n.signin.signup != nil {
				complete = n.signin.signup
			}
			selection.FormPostCallback = &oauthhttp.FormPostCallbackConfig{Network: network, Provider: n.profile, Complete: complete, Rate: s.state.httpRate.limiter, Cookie: f.session.config.Cookie, CSRFCookie: n.signin.csrfCookie, Origin: identityhttp.Origin(n.origin), CallbackAllowlist: n.callbacks, Audience: n.signin.audience, Now: time.Now, MaximumDuration: n.duration, MFAHandoff: n.signin.totp != nil}
			if n.http.LinkStart {
				selection.FormPostCallback.Link = n.owner
			}
		}
		if n.http.Popup {
			if n.signin.signup != nil {
				return nil, identity.InvalidInputError{Field: "reference_http_social_popup"}
			}
			selection.SigninStart.PopupMode = true
			selection.PopupComplete = &oauthhttp.PopupCompleteConfig{Network: network, Provider: n.profile, Popup: n.signin.complete, Rate: s.state.httpRate.limiter, Cookie: f.session.config.Cookie, FlowCookie: n.signin.flowCookie, Device: *f.httpPreAuth.device, CSRFCookie: n.signin.csrfCookie, Origin: identityhttp.Origin(n.origin), CallbackAllowlist: n.callbacks, Audience: n.signin.audience, Now: time.Now, MaximumDuration: n.duration, MFA: n.signin.totp != nil}
		}
	}
	if n.http.Refresh {
		if n.refresh == nil || n.sessionNow == nil {
			return nil, identity.InvalidInputError{Field: "reference_http_social_refresh"}
		}
		selection.Refresh = &oauthhttp.ProviderRefreshConfig{
			Network: network, ProviderID: n.profile.ID, Service: providerRefreshHTTP{owner: n.refresh},
			Sessions: f.session.reader, Rate: s.state.httpRate.limiter, Cookie: f.session.config.Cookie,
			Origin: identityhttp.Origin(n.origin), PolicyRevision: n.version, Now: n.sessionNow, MaximumDuration: n.duration,
		}
	}
	if n.http.ProviderInfo {
		selection.ProviderInfo = &oauthhttp.ProviderInfoConfig{
			Network: network, ProviderID: n.profile.ID, Service: providerInfoHTTP{owner: n.owner},
			Sessions: f.session.reader, Rate: s.state.httpRate.limiter, Cookie: f.session.config.Cookie,
			PolicyRevision: n.version, Now: n.sessionNow, MaximumDuration: n.duration,
		}
	}
	if n.http.AccessToken {
		if n.accessToken == nil || n.sessionNow == nil {
			return nil, identity.InvalidInputError{Field: "reference_http_social_access_token"}
		}
		selection.AccessToken = &oauthhttp.ProviderAccessTokenConfig{
			Network: network, ProviderID: n.profile.ID, Service: providerAccessTokenHTTP{owner: n.owner},
			Sessions: f.session.reader, Rate: s.state.httpRate.limiter, Cookie: f.session.config.Cookie,
			Origin: identityhttp.Origin(n.origin), PolicyRevision: n.version, Now: n.sessionNow, MaximumDuration: n.duration,
		}
	}
	feature, err := oauthhttp.NewFeature(selection)
	if err != nil {
		return nil, err
	}
	ops := feature.Operations()
	if n.http.Logout {
		if n.logout == nil {
			return nil, identity.InvalidInputError{Field: "reference_http_social_logout"}
		}
		logout, err := oauthhttp.NewLogoutFeature(oauthhttp.LogoutConfig{
			Network: network, Service: logoutHTTP{owner: n.logout.service}, Rate: s.state.httpRate.limiter, Cookie: f.session.config.Cookie,
			Origin: identityhttp.Origin(n.origin), FinalRedirectAllowlist: n.logout.finals, MaximumDuration: n.duration,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, logout.Operations()...)
	}
	for i := range ops {
		ops[i].Handler = s.guardSessionLifetime(ops[i].Handler)
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/oauth", Operations: ops})
	if err != nil {
		return nil, err
	}
	return &feature, nil
}

// socialOAuthNavigation admits the form_post provider's cross-site callback
// POST from its exact issuer origin; no other social route is a navigation.
func (s *Server) socialOAuthNavigation() []identityhttp.CORSRoutePolicy {
	f := s.state.features
	if f == nil || f.socialOAuth == nil || f.socialOAuth.http == nil || !f.socialOAuth.http.FormPost {
		return nil
	}
	issuer, err := url.Parse(f.socialOAuth.profile.Issuer)
	if err != nil {
		return nil
	}
	return []identityhttp.CORSRoutePolicy{{Method: http.MethodPost, Path: "/v1/oauth/callback/form-post", Credentials: identityhttp.CORSOAuthFormPostNavigation, Origins: []identityhttp.Origin{identityhttp.Origin(issuer.Scheme + "://" + issuer.Host)}}}
}
