package oauthhttp

import (
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// formPostLinkResultCookie carries a form_post link's sealed result from the
// form-post callback's 303 to GET /v1/oauth/callback. It is host-only
// (__Secure- with no Domain), Secure, HttpOnly and SameSite=Lax, scoped to
// exactly the callback path, lives at most a minute and is cleared by the
// callback whatever its outcome. Its value is never logged.
const (
	formPostLinkResultCookie = "__Secure-identity_oauth_link_result"
	formPostLinkResultPath   = "/v1/oauth/callback"
	formPostLinkResultMaxAge = 60
)

// formPostLinkResultSet is the result cookie for one sealed result, or false
// when the result is not a bounded canonical base64url value the callback's
// cookie decoder accepts.
func formPostLinkResultSet(result oauth.EncryptedIdentityResult) (string, bool) {
	value := string(result)
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	valid := err == nil && len(raw) > 0 && len(value) <= oauth.MaxFormPostLinkResultBytes && len(formPostLinkResultCookie)+1+len(value) <= 3800
	clear(raw)
	if !valid {
		return "", false
	}
	// #nosec G124 -- the result cookie is Secure, HttpOnly, host-only and SameSite=Lax, scoped to the callback path for at most a minute.
	cookie := http.Cookie{Name: formPostLinkResultCookie, Value: value, Path: formPostLinkResultPath, MaxAge: formPostLinkResultMaxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	return cookie.String(), true
}

// formPostLinkResultClear deletes the result cookie with its exact
// attributes.
func formPostLinkResultClear() string {
	// #nosec G124 -- deletion of the Secure, HttpOnly, SameSite=Lax result cookie.
	cookie := http.Cookie{Name: formPostLinkResultCookie, Value: "", Path: formPostLinkResultPath, MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	return cookie.String()
}

type formPostLinkCallbackState struct {
	facts    identityhttp.NetworkFacts
	complete oauth.FormPostLinkCompleteRequest
}

// newFormPostLinkCallbackHandler serves GET /v1/oauth/callback for a
// form_post provider's explicit links. The form-post callback sealed the
// provider's form and answered 303 here with the result cookie; the browser
// arrives with it and its Lax session cookie and no query. Provider/IP
// admission precedes the native completion, which opens the result, requires
// its transaction to have been received and to be owned by the session, and
// links through the unchanged explicit-link path. A committed link replays.
// Every response clears the result cookie and carries no-store and
// Referrer-Policy: no-referrer; only a linked or provider-denied outcome
// redirects 303 to the transaction's original callback.
func newFormPostLinkCallbackHandler(c Config) (http.Handler, error) {
	if missing(c.FormPostLink) || !missing(c.Callback) || c.Signin != nil || !c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || c.OAuth2 != nil || c.LinkTokenMode || len(c.CallbackAllowlist) == 0 {
		return nil, identityhttp.ErrInvalidInput
	}
	c.Provider.Scopes, c.Provider.Algorithms = slices.Clone(c.Provider.Scopes), slices.Clone(c.Provider.Algorithms)
	c.CallbackAllowlist = slices.Clone(c.CallbackAllowlist)
	if c.Provider.ID == "" || c.Provider.ValidateFormPostCallback() != nil || c.Provider.RedirectURI != string(c.Origin)+formPostCallbackPath {
		return nil, identityhttp.ErrInvalidInput
	}
	for _, callback := range c.CallbackAllowlist {
		validated, err := oauth.NewValidatedCallbackURL(callback, c.CallbackAllowlist)
		if err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
		u := validated.URL()
		if u.Scheme+"://"+u.Host != string(c.Origin) {
			return nil, identityhttp.ErrInvalidInput
		}
	}
	authentication, err := c.Cookie.DeletionAttributes()
	if err != nil || authentication.SameSite != http.SameSiteLaxMode || authentication.Name == formPostLinkResultCookie {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[formPostLinkCallbackState]{MaximumDuration: c.MaximumDuration, Reject: formPostCallbackReject,
		Decode: func(r *http.Request) (s formPostLinkCallbackState, err error) {
			if r.Method != http.MethodGet || r.URL.Path != formPostLinkResultPath || r.URL.EscapedPath() != formPostLinkResultPath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Scheme() != "https" || s.facts.Origin() != string(c.Origin) {
				return s, identity.ForbiddenError{}
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if callbackOriginPresent(r) {
				if _, err := origins.CheckBound(r, c.Origin); err != nil {
					return s, identity.ForbiddenError{}
				}
			}
			bearer, err := decoder.RequiredCookieBearer(r, authentication.Name)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := session.ParseToken(bearer.Token()); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			result, err := decoder.RequiredCookieBearer(r, formPostLinkResultCookie)
			if err != nil {
				return s, identity.ForbiddenError{}
			}
			s.complete = oauth.FormPostLinkCompleteRequest{Result: oauth.EncryptedIdentityResult(result.Token()), TenantID: s.facts.TenantID(), Provider: oauth.ProviderID(c.Provider.ID), Session: bearer, Origin: string(c.Origin), Network: s.facts.ClientIP().String()}
			return s, s.complete.Validate()
		},
		Authenticate: func(r *http.Request, s formPostLinkCallbackState) (formPostLinkCallbackState, error) {
			admission, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, "identity.oauth.callback", c.Provider.ID)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return s, providerRateFailure{retry: admission.RetryAfter}
			}
			if err != nil {
				return s, err
			}
			if !admission.Allowed {
				return s, identityhttp.ErrRateUnavailable
			}
			return s, nil
		},
		Admit: func(*http.Request, formPostLinkCallbackState) error { return nil },
		Handle: func(w http.ResponseWriter, r *http.Request, s formPostLinkCallbackState) {
			owner := r.Context().Value(sharedCallbackKey{}).(*sharedCallbackDelivery)
			if owner.responseCommitted {
				return
			}
			out, err := c.FormPostLink.CompleteFormPostLink(r.Context(), s.complete)
			if err != nil {
				formPostCallbackReject(w, r, err)
				return
			}
			redirect, ok := out.Outcome.RedirectURI()
			if _, err := oauth.NewValidatedCallbackURL(redirect.String(), c.CallbackAllowlist); err != nil || !ok || r.Context().Err() != nil {
				formPostCallbackReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			owner.redirect, owner.ctx = redirect.String(), r.Context()
			http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
		},
	})
	if err != nil {
		return nil, err
	}
	return &sharedCallbackHandler{pipeline: pipeline, always: []string{formPostLinkResultClear()}}, nil
}
