package reference

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/session"
)

func composePhoneSigninHTTP(c StoreConfiguration, native *phoneSigninState, original *preAuthHTTPState) (*passwordSigninHTTPState, error) {
	if c.HTTPPhoneSignin == nil {
		return nil, nil
	}
	if c.PhoneSignin == nil || native == nil || native.owner == nil || native.preauth == nil || c.PasswordSignin == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_phone_signin"}
	}
	selected, profile := c, *c.PasswordSignin
	profile.MFA, profile.TOTP, profile.Recovery, profile.OTP, profile.TrustedDevice = nil, nil, nil, nil, nil
	selected.PasswordSignin = &profile
	selected.HTTPPasswordSignin = c.HTTPPhoneSignin
	state, err := composePasswordSigninHTTP(selected, original)
	if err != nil || state == nil {
		return state, err
	}
	// A selected phone MFA owner always delivers its challenge-only
	// continuation; enrolled accounts are otherwise unable to sign in.
	state.mfaContinuation = c.PhoneSignin.TOTP != nil
	return state, nil
}

func (s *Server) phoneSigninFeature(network identityhttp.NetworkConfig, f FeatureSet) (*identityhttp.Feature, error) {
	h := s.state.features.httpPhoneSignin
	if h == nil {
		return nil, nil
	}
	p := s.state.features.httpPreAuth
	if p == nil || p.device == nil || s.state.httpRate == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_phone_signin"}
	}
	owner, err := f.PhoneSignin()
	if err != nil {
		return nil, err
	}
	// Both guarded handles expose the native phone rate source. Only an
	// explicitly selected handle also carries the CAPTCHA-consuming port.
	service, ok := owner.(passwordhttp.SigninService)
	if !ok {
		return nil, identity.InvalidInputError{Field: "reference_http_phone_signin"}
	}
	_, captcha := owner.(composedPhoneSigninCaptcha)
	selectFeature, err := phoneSigninFeature(captcha, s.oidcLogoutCSRFCookie())
	if err != nil {
		return nil, err
	}
	config := passwordhttp.SigninConfig{Network: network, Service: service, Rate: s.state.httpRate.limiter, Origin: identityhttp.Origin(h.preauth.Origin), CallbackURL: h.preauth.CallbackURL, Lifetime: p.lifetime, FlowCookie: h.preauth.Cookie, SessionCookie: h.sessionCookie, Device: *p.device, ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision, Audience: h.audience, Now: time.Now, MaximumDuration: s.state.features.timeout, MFAContinuation: h.mfaContinuation}
	s.selectIdentifierLastLoginHint(&config, PhonePasswordLoginMethod)
	// A selected phone remembered-device owner completes the phone
	// continuation at sign-in, as the email route does.
	if native := s.state.features.phoneSignin; native != nil && native.trustedDeviceUse != nil {
		devices, err := f.PhoneTrustedDeviceUse()
		if err != nil {
			return nil, err
		}
		if config.Service, err = withReferenceTrustedDeviceSignin(&config, devices); err != nil {
			return nil, identity.InvalidInputError{Field: "reference_http_phone_signin"}
		}
	}
	feature, err := selectFeature(config)
	if err != nil {
		return nil, err
	}
	return &feature, nil
}

// phoneSigninFeature selects the phone sign-in feature constructor. OIDC
// logout has a distinct CSRF delivery profile, which no CAPTCHA profile
// combines with, as for email password signin.
func phoneSigninFeature(captcha bool, logout *session.CSRFCookiePolicy) (func(passwordhttp.SigninConfig) (identityhttp.Feature, error), error) {
	switch {
	case logout != nil && captcha:
		return nil, identity.InvalidInputError{Field: "reference_oauth_confidential_oidc_logout_phone_profile"}
	case logout != nil:
		policy := *logout
		return func(c passwordhttp.SigninConfig) (identityhttp.Feature, error) {
			return passwordhttp.NewPhoneSigninFeatureWithSigninCSRFCookie(c, policy)
		}, nil
	case captcha:
		return passwordhttp.NewPhoneSigninFeatureWithCaptcha, nil
	default:
		return passwordhttp.NewPhoneSigninFeature, nil
	}
}

// oidcLogoutCSRFCookie returns the confidential OIDC issuer's selected
// RP-initiated logout synchronizer cookie, or nil when logout is unselected.
func (s *Server) oidcLogoutCSRFCookie() *session.CSRFCookiePolicy {
	issuer := s.state.features.oauthConfidentialOIDC
	if issuer == nil || issuer.transport == nil || issuer.logout == nil {
		return nil
	}
	policy := issuer.logout.config.CSRFCookie
	return &policy
}

// selectIdentifierLastLoginHint adds the browser's last-login hint to a
// username or phone sign-in route when the selected hint codec allows its
// method, as the email route carries "password".
func (s *Server) selectIdentifierLastLoginHint(config *passwordhttp.SigninConfig, method session.LoginMethodID) {
	sessionHTTP := s.state.features.httpSession
	if sessionHTTP == nil || sessionHTTP.config.LastLoginMethod == nil || !sessionHTTP.config.LastLoginMethod.Allows(method) {
		return
	}
	config.LastLoginMethod, config.LastLoginMethodID = sessionHTTP.config.LastLoginMethod, method
}
