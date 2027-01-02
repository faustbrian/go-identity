package oauthhttp

import (
	"errors"
	"net/http"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// The fail-closed refusals the handlers share. Each is pure, so its rows
// reach every clause directly, including those a handler's earlier checks
// make unreachable there.

// providerRateAdmission maps a provider rate admission to its refusal: a
// limiter error as is, and an admission that is neither allowed nor an error
// as ErrRateUnavailable, so no request proceeds unadmitted.
func providerRateAdmission(result identityhttp.AuthRateResult, err error) error {
	if err != nil {
		return err
	}
	if !result.Allowed {
		return identityhttp.ErrRateUnavailable
	}
	return nil
}

// providerRateRefusal is providerRateAdmission with ErrRateLimited carrying
// the limiter's Retry-After.
func providerRateRefusal(result identityhttp.AuthRateResult, err error) error {
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return providerRateFailure{retry: result.RetryAfter}
	}
	return providerRateAdmission(result, err)
}

// sessionUserIn is the tenant-isolation refusal for a read session's
// bindings: they must read, name the request's tenant and record a
// non-anonymous authentication.
func sessionUserIn(spec session.SessionSpec, err error, tenant identity.TenantID) (session.SessionSpec, bool) {
	if err != nil || spec.TenantID != tenant || spec.Authentication.Kind == session.AuthenticationAnonymous {
		return session.SessionSpec{}, false
	}
	return spec, true
}

// cookieCredential admits a session cookie credential only for a token that
// parsed and builds a cookie credential; anything else is ForbiddenError.
func cookieCredential(token session.Token, err error) (session.Credential, error) {
	if err != nil {
		return session.Credential{}, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return session.Credential{}, identity.ForbiddenError{}
	}
	return credential, nil
}

// userCaller builds a user's authorization context for one action on one
// resource and refuses, as unavailable, one the authorizer would refuse.
func userCaller(revision authorization.Revision, tenant identity.TenantID, user identity.UserID, action string, resource authorization.Resource, now time.Time) (authorization.DecisionContext, error) {
	caller := authorization.DecisionContext{PolicyRevision: revision, Request: authorization.Request{
		Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
		Action: authorization.Action(action), Resource: resource, Environment: authorization.Environment{Time: now.UTC()},
	}}
	if caller.Validate() != nil {
		return authorization.DecisionContext{}, identityhttp.ErrUnavailable
	}
	return caller, nil
}

// signinCallbackRequest builds the native signin callback request and
// refuses one the owner would refuse.
func signinCallbackRequest(callback oauth.Callback, tenant identity.TenantID, flow bearerauth.BearerCredential, origin, network, device string) (oauth.SigninCallbackRequest, error) {
	request := oauth.SigninCallbackRequest{Callback: callback, TenantID: tenant, FlowCookie: flow, Origin: origin, Network: network, Device: device}
	if err := request.Validate(); err != nil {
		return oauth.SigninCallbackRequest{}, err
	}
	return request, nil
}

// deliveryCookieAttributes builds the session and CSRF cookie attributes a
// delivery sets, refusing when either policy refuses.
func deliveryCookieAttributes(cookie session.CookiePolicy, csrf session.CSRFCookiePolicy, remember session.RememberPolicy, now, expires time.Time) (http.Cookie, http.Cookie, error) {
	// #nosec G124 -- session.CookiePolicy cookies are Secure and HttpOnly with the configured SameSite.
	authentication, err := cookie.Attributes(remember, now, expires)
	if err != nil {
		return http.Cookie{}, http.Cookie{}, err
	}
	// #nosec G124 -- the CSRF cookie is Secure with the configured SameSite and readable by design so same-origin code can copy the session-bound synchronizer token into X-CSRF-Token.
	synchronizer, err := csrf.Attributes(remember, now, expires)
	if err != nil {
		return http.Cookie{}, http.Cookie{}, err
	}
	return authentication, synchronizer, nil
}

// revealedSessionToken passes a revealed session token on only when it
// re-parses, so a delivery never sets a cookie ParseToken would refuse.
func revealedSessionToken(wire string, err error) (string, error) {
	if err != nil {
		return "", identityhttp.ErrUnavailable
	}
	if _, err := session.ParseToken(wire); err != nil {
		return "", identityhttp.ErrUnavailable
	}
	return wire, nil
}

// revealedCSRFToken passes a revealed CSRF synchronizer on only when it
// re-parses.
func revealedCSRFToken(wire string, err error) (string, error) {
	if err != nil {
		return "", identityhttp.ErrUnavailable
	}
	if _, err := session.ParseCSRFToken(wire); err != nil {
		return "", identityhttp.ErrUnavailable
	}
	return wire, nil
}

// mfaHandoffCookie renders the OAuth MFA handoff cookie for a continuation
// bearer, refusing a lifetime under one second or a cookie net/http would
// refuse to set.
func mfaHandoffCookie(token string, maxAge int) (string, error) {
	if maxAge < 1 {
		return "", identityhttp.ErrUnavailable
	}
	cookie := http.Cookie{Name: MFAHandoffCookie, Value: token, Path: MFAHandoffPath, MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if cookie.Valid() != nil {
		return "", identityhttp.ErrUnavailable
	}
	return cookie.String(), nil
}
