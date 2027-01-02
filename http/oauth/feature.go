// Package oauthhttp provides opt-in query/S256 relying-party transport. It owns
// no state, account, session, provider protocol or transaction engine.
package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// CallbackService resolves authenticated original rate attribution separately
// from the protected callback. The native owner must reserve state before
// releasing PKCE/exchanging and commit link effects through its sole root owner.
// Neither method may trust an inbound actor or treat attribution as authority.
type CallbackService interface {
	CallbackRateSource(context.Context, oauth.CallbackRequest) (oauth.CallbackRateContext, error)
	Callback(context.Context, oauth.CallbackRequest) (oauth.CallbackResult, error)
}

// SessionReader is the existing current session boundary used only at link
// initiation. Callback retries must not require a newly valid session epoch.
type SessionReader interface {
	Get(context.Context, session.GetRequest) (session.GetResult, error)
}

// Config selects one explicitly configured query provider at its exact
// callback URL, not a provider selected by inbound issuer/host. This finite
// profile supports cookie explicit-self linking, with existing-account signin
// callback only when Signin is explicitly configured. Hybrid is not enabled;
// a form_post provider links through FormPostLink and the form-post route,
// and direct-token and popup signin are separate opt-in routes. Compose each chosen operation
// explicitly with NewFeature. All services/clock/limiter are borrowed and must
// be prompt, bounded and concurrency-safe. Construction performs no IO.
type Config struct {
	Network  identityhttp.NetworkConfig
	Provider oauth.ProviderProfile
	// OAuth2 explicitly selects strict same-origin UserInfo code/query/S256
	// instead of OIDC. Nil retains nonce and RFC9207 issuer requirements.
	// Facts are copied and must match the native owner's authenticated profile.
	// No vendor token policy, discovery or provider inference is enabled.
	OAuth2            *oauth.OAuth2UserInfoDetails
	Start             oauth.LinkStarter
	Callback          CallbackService
	Sessions          SessionReader
	Rate              *identityhttp.AuthRateLimiter
	Cookie            session.CookiePolicy
	Origin            identityhttp.Origin
	CallbackAllowlist []string
	PolicyRevision    authorization.Revision
	Now               func() time.Time
	MaximumDuration   time.Duration
	// Signin explicitly adds existing-account native signin to the shared
	// callback URL. Nil preserves the original linking-only callback unchanged.
	Signin *SigninCallbackConfig
	// LinkTokenMode opts link-start in to "mode":"token", which returns the
	// transaction's state and nonce for a signed-in platform client instead
	// of a provider redirect. False refuses every mode member.
	LinkTokenMode bool
	// FormPostLink completes explicit links of a form_post provider
	// (Provider.ResponseMode "form_post", returning to
	// /v1/oauth/callback/form-post). On link-start it is unused: the start
	// delivers the transaction's correlation in the path-scoped frontchannel
	// cookie. On the callback it replaces Callback: GET /v1/oauth/callback
	// with no query presents the sealed result from the form_post link result
	// cookie together with the session cookie. It is required for a form_post
	// callback and refused otherwise.
	FormPostLink oauth.FormPostLink
}

// FeatureConfig selects operations independently; nil advertises no operation.
// Empty selection is invalid. Compose selected operations with the same rate
// owner. SigninStart does not implicitly enable a callback or account linking.
type FeatureConfig struct {
	LinkStart, Callback *Config
	SigninStart         *SigninStartConfig
	// SigninToken selects POST /v1/oauth/signin-token for token-mode starts.
	// It requires SigninStart with TokenMode in the same composition.
	SigninToken *SigninTokenConfig
	// FormPostCallback selects POST /v1/oauth/callback/form-post for a
	// form_post provider. It requires a form_post SigninStart (with its
	// Complete) or a form_post LinkStart (with its Link, and Callback for the
	// same provider with the same FormPostLink owner and session cookie) in
	// the same composition, and each of those requires it.
	FormPostCallback *FormPostCallbackConfig
	// PopupComplete selects POST /v1/oauth/popup-complete for popup-mode
	// starts. It requires SigninStart with PopupMode and a Callback whose
	// Signin answers popup callbacks, in the same composition; a PopupMode
	// start without it is refused.
	PopupComplete *PopupCompleteConfig
	// LinkToken selects POST /v1/account/link-token for token-mode link
	// starts. It requires LinkStart with LinkTokenMode in the same composition.
	LinkToken *LinkTokenConfig
	// Refresh selects stored provider refresh independently of linking and signin.
	Refresh *ProviderRefreshConfig
	// ProviderInfo selects one current-cookie read of an owned provider account.
	ProviderInfo *ProviderInfoConfig
	// AccessToken selects stored-only access-token disclosure independently of
	// provider refresh and provider metadata. Nil leaves the route disabled.
	AccessToken *ProviderAccessTokenConfig
}

// NewFeature contributes only actual selected handlers and their wire contracts.
func NewFeature(c FeatureConfig) (identityhttp.Feature, error) {
	if c.LinkStart == nil && c.Callback == nil && c.SigninStart == nil && c.Refresh == nil && c.ProviderInfo == nil && c.AccessToken == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	// signin-token completes only what this composition's token-mode start
	// issued: the same provider profile, origin and original browser custody.
	if c.SigninToken != nil && (c.SigninStart == nil || !c.SigninStart.TokenMode || c.SigninStart.OAuth2 != nil || !reflect.DeepEqual(c.SigninToken.Provider, c.SigninStart.Provider) || c.SigninToken.Origin != c.SigninStart.Origin || c.SigninToken.FlowCookie != c.SigninStart.FlowCookie || !reflect.DeepEqual(c.SigninToken.Device, c.SigninStart.Device) || !slices.Equal(c.SigninToken.CallbackAllowlist, c.SigninStart.CallbackAllowlist)) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	if !validFormPostComposition(c) || !validPopupComposition(c) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	var operations []identityhttp.OperationDescriptor
	for _, selected := range []struct {
		config   *Config
		callback bool
	}{{c.LinkStart, false}, {c.Callback, true}} {
		if selected.config == nil {
			continue
		}
		handler, err := newHandler(*selected.config, selected.callback)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		action := "identity.account.link-start"
		// #nosec G101 -- CSRF header name and policy, not a credential.
		csrf := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
		if selected.callback {
			action = "identity.oauth.callback"
			csrf = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/oauth", OperationID: action, Handler: handler, CSRF: csrf, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = wireOperation(*selected.config, selected.callback)
		operations = append(operations, op)
	}
	if c.SigninStart != nil {
		handler, err := NewSigninStartHandler(*c.SigninStart)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/oauth", OperationID: "identity.oauth.signin-start", Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = wireSigninStart(*c.SigninStart)
		operations = append(operations, op)
	}
	if c.SigninToken != nil {
		handler, err := NewSigninTokenHandler(*c.SigninToken)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/oauth", OperationID: "identity.oauth.signin-token", Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = wireSigninToken(*c.SigninToken)
		operations = append(operations, op)
	}
	if c.FormPostCallback != nil {
		handler, err := NewFormPostCallbackHandler(*c.FormPostCallback)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/oauth", OperationID: formPostCallbackOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFBoundOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = wireFormPostCallback(*c.FormPostCallback)
		operations = append(operations, op)
	}
	if c.PopupComplete != nil {
		handler, err := NewPopupCompleteHandler(*c.PopupComplete)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/oauth", OperationID: popupCompleteOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = wirePopupComplete(*c.PopupComplete)
		operations = append(operations, op)
	}
	if c.LinkToken != nil {
		// link-token completes only what this composition's token-mode link
		// start issued: the same provider, origin, session cookie and callbacks.
		if c.LinkStart == nil || !c.LinkStart.LinkTokenMode || c.LinkStart.OAuth2 != nil || !reflect.DeepEqual(c.LinkToken.Provider, c.LinkStart.Provider) || c.LinkToken.Origin != c.LinkStart.Origin || c.LinkToken.Cookie != c.LinkStart.Cookie || !slices.Equal(c.LinkToken.CallbackAllowlist, c.LinkStart.CallbackAllowlist) {
			return identityhttp.Feature{}, identityhttp.ErrInvalidInput
		}
		op, err := newLinkTokenOperation(*c.LinkToken)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	if c.Refresh != nil {
		op, err := newProviderRefreshOperation(*c.Refresh)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	if c.ProviderInfo != nil {
		op, err := newProviderInfoOperation(*c.ProviderInfo)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	if c.AccessToken != nil {
		handler, err := NewProviderAccessTokenHandler(*c.AccessToken)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		cookie, err := c.AccessToken.Cookie.DeletionAttributes()
		if err != nil {
			return identityhttp.Feature{}, identityhttp.ErrInvalidInput
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "identity/oauth", OperationID: providerAccessTokenOperation, Handler: handler, MaximumSerializedBytes: 16384,
			// #nosec G101 -- CSRF header name and policy, not a credential.
			CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = providerAccessTokenWire(cookie.Name, c.AccessToken.Origin)
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/oauth", Operations: operations})
}

// NewCallbackHandler acquires exact parsed state and the original browser; the
// native owner resolves its actor. All parsed custody is destroyed on return,
// including parsing/admission failures and middleware short circuits.
func NewCallbackHandler(c Config) (http.Handler, error) { return newHandler(c, true) }

// NewLinkStartHandler selects the cookie/fresh-self keyed initiation operation.
func NewLinkStartHandler(c Config) (http.Handler, error) { return newHandler(c, false) }

type callbackKey struct{}
type callbackOwner struct{ parsed oauth.Callback }
type requestState struct {
	facts    identityhttp.NetworkFacts
	start    oauth.LinkStartRequest
	callback oauth.CallbackRequest
	source   oauth.CallbackRateContext
}
type wireStart struct {
	Provider       string          `json:"provider"`
	Callback       string          `json:"callback"`
	ErrorCallback  string          `json:"errorCallback"`
	Scopes         []string        `json:"scopes"`
	SignupDisabled bool            `json:"signupDisabled"`
	Mode           json.RawMessage `json:"mode,omitempty"`
}

func missing(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	return (r.Kind() == reflect.Pointer || r.Kind() == reflect.Func || r.Kind() == reflect.Interface) && r.IsNil()
}

func newHandler(c Config, callback bool) (http.Handler, error) {
	formPost := c.Provider.ResponseMode == "form_post"
	// Only a form_post callback completes through FormPostLink.
	if callback && formPost == missing(c.FormPostLink) || !callback && !missing(c.FormPostLink) {
		return nil, identityhttp.ErrInvalidInput
	}
	if callback && formPost {
		return newFormPostLinkCallbackHandler(c)
	}
	if callback && c.Signin != nil {
		return newSigninCallbackHandler(c)
	}
	if !c.Rate.Configured() || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || callback && missing(c.Callback) || !callback && (missing(c.Start) || missing(c.Sessions) || c.PolicyRevision == 0 || c.Now == nil || len(c.CallbackAllowlist) == 0) {
		return nil, identityhttp.ErrInvalidInput
	}
	c.Provider.Scopes, c.Provider.Algorithms = slices.Clone(c.Provider.Scopes), slices.Clone(c.Provider.Algorithms)
	c.CallbackAllowlist = slices.Clone(c.CallbackAllowlist)
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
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
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origin, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	redirect, err := url.Parse(c.Provider.RedirectURI)
	if err != nil || c.Provider.ID == "" {
		return nil, identityhttp.ErrInvalidInput
	}
	// A form_post link start returns to the form_post callback and delivers
	// its one-use correlation in the path-scoped frontchannel cookie; the
	// session cookie never reaches the provider's cross-site POST.
	var frontchannel session.FrontchannelCookiePolicy
	if formPost {
		frontchannel, err = session.NewFrontchannelCookiePolicy(formPostCallbackPath)
		if err != nil || c.OAuth2 != nil || c.LinkTokenMode || c.Provider.ValidateFormPostCallback() != nil || redirect.String() != string(c.Origin)+formPostCallbackPath {
			return nil, identityhttp.ErrInvalidInput
		}
	} else {
		if redirect.String() != string(c.Origin)+"/v1/oauth/callback" {
			return nil, identityhttp.ErrInvalidInput
		}
		selectedOAuth2, err := snapshotQueryProfile(c.Provider, c.OAuth2)
		if err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
		c.OAuth2 = selectedOAuth2
	}
	path, action := "/v1/account/link-start", "identity.account.link-start"
	if callback {
		path, action = "/v1/oauth/callback", "identity.oauth.callback"
	}
	reject := func(w http.ResponseWriter, _ *http.Request, cause error) {
		status, code := http.StatusServiceUnavailable, "unavailable"
		var invalid identity.InvalidInputError
		var forbidden identity.ForbiddenError
		var proofDenied identity.ProofDeniedError
		var conflict identity.ConflictError
		var oauthError *oauth.Error
		switch {
		case errors.As(cause, &invalid), errors.Is(cause, identityhttp.ErrInvalidInput):
			status, code = 400, "invalid_request"
		case errors.As(cause, &forbidden), errors.As(cause, &proofDenied):
			status, code = 403, "denied"
		case errors.As(cause, &conflict):
			status, code = 409, "conflict"
		case errors.Is(cause, identityhttp.ErrRateLimited):
			status, code = 429, "rate_limited"
		case errors.As(cause, &oauthError):
			if oauthError.Kind() == oauth.InvalidInput {
				status, code = 400, "invalid_request"
			} else if oauthError.Kind() == oauth.InvalidProof || oauthError.Kind() == oauth.Refused {
				status, code = 403, "denied"
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(struct {
			Error string `json:"error"`
		}{code})
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[requestState]{MaximumDuration: c.MaximumDuration, Reject: reject,
		Decode: func(r *http.Request) (s requestState, err error) {
			if r.URL.Path != path || r.URL.EscapedPath() != path || r.URL.ForceQuery || len(r.Trailer) != 0 || callback && r.Method != http.MethodGet || !callback && r.Method != http.MethodPost || callback && r.ContentLength != 0 || !callback && r.URL.RawQuery != "" {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Scheme() != "https" || s.facts.Origin() != string(c.Origin) {
				return s, identity.ForbiddenError{}
			}
			bearer, err := decoder.RequiredCookieBearer(r, cookie.Name)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := session.ParseToken(bearer.Token()); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			keyPolicy := identityhttp.HeaderRequired
			if callback {
				keyPolicy = identityhttp.HeaderForbidden
			}
			key, _, err := decoder.IdempotencyKey(r, keyPolicy)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if callback {
				// Top-level provider GET navigation normally has no Origin. Any
				// present origin is still checked, never used to choose authority.
				if callbackOriginPresent(r) {
					if _, err := origin.CheckBound(r, c.Origin); err != nil {
						return s, identity.ForbiddenError{}
					}
				}
				parsed, err := parseSelectedQueryCallback(r.Context(), r.URL.RawQuery, c.Provider, c.OAuth2)
				if err != nil {
					return s, err
				}
				r.Context().Value(callbackKey{}).(*callbackOwner).parsed = parsed
				s.callback = oauth.CallbackRequest{Callback: parsed, TenantID: s.facts.TenantID(), Session: bearer, Origin: string(c.Origin), Network: s.facts.ClientIP().String()}
				return s, s.callback.Validate()
			}
			csrfToken, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return s, identity.ForbiddenError{}
			}
			body, err := identityhttp.DecodeJSON[wireStart](decoder, r)
			// An explicit null, like any other value but "token", is refused.
			if err != nil || body.Provider != c.Provider.ID || body.Mode != nil && (!c.LinkTokenMode || string(body.Mode) != `"token"`) {
				return s, identityhttp.ErrInvalidInput
			}
			success, err := oauth.NewValidatedCallbackURL(body.Callback, c.CallbackAllowlist)
			if err != nil {
				return s, err
			}
			failure, err := oauth.NewValidatedCallbackURL(body.ErrorCallback, c.CallbackAllowlist)
			if err != nil {
				return s, err
			}
			scopes, err := oauth.NewScopeSet(body.Scopes)
			if err != nil || !slices.Equal(scopes.Values(), c.Provider.Scopes) {
				return s, identityhttp.ErrInvalidInput
			}
			s.start = oauth.LinkStartRequest{TenantID: s.facts.TenantID(), Provider: oauth.ProviderID(body.Provider), Callback: success, ErrorCallback: failure, Scopes: scopes, SignupDisabled: body.SignupDisabled, TokenMode: body.Mode != nil, IdempotencyKey: key, Session: bearer, CSRFToken: csrfToken, Origin: string(c.Origin), Network: s.facts.ClientIP().String()}
			return s, nil
		},
		Authenticate: func(r *http.Request, s requestState) (requestState, error) {
			out, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, action, c.Provider.ID)
			if err != nil || !out.Allowed {
				if err == nil {
					err = identityhttp.ErrRateUnavailable
				}
				return s, err
			}
			if callback {
				s.source, err = c.Callback.CallbackRateSource(r.Context(), s.callback)
				return s, err
			}
			token, err := session.ParseToken(s.start.Session.Token())
			if err != nil {
				return s, err
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return s, err
			}
			current, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.start.TenantID, Credential: credential})
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			if !current.Authenticated || current.ValidateAt(c.Now()) != nil {
				return s, identity.ForbiddenError{}
			}
			original, err := current.Session.Bindings()
			if err != nil || original.TenantID != s.start.TenantID {
				return s, identity.ForbiddenError{}
			}
			s.start.Caller = authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(s.start.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(original.UserID)}, Action: authorization.Action(action), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(original.UserID)}, Environment: authorization.Environment{Time: c.Now()}}}
			return s, s.start.Validate()
		},
		Admit: func(r *http.Request, s requestState) error {
			if !callback {
				return s.start.Validate()
			}
			if s.source.ProviderID != c.Provider.ID {
				return identity.ForbiddenError{}
			}
			out, err := c.Rate.AdmitProviderTransaction(r.Context(), s.facts, action, s.source.ProviderID, s.source.TransactionID, s.source.Lifetime)
			if err == nil && !out.Allowed {
				return identityhttp.ErrRateUnavailable
			}
			return err
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s requestState) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if callback {
				out, err := c.Callback.Callback(r.Context(), s.callback)
				if err != nil {
					reject(w, r, err)
					return
				}
				redirect, ok := out.Outcome.RedirectURI()
				if !ok {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
				return
			}
			out, err := c.Start.LinkStart(r.Context(), s.start)
			if err != nil {
				reject(w, r, err)
				return
			}
			if s.start.TokenMode {
				if !validSigninTokenStartProjection(oauth.SigninStartResult{RedirectURI: out.RedirectURI, State: out.State, Nonce: out.Nonce, TransactionID: out.TransactionID, ExpiresAt: out.ExpiresAt}, c.Now()) {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(struct {
					State         string    `json:"state"`
					Nonce         string    `json:"nonce"`
					TransactionID string    `json:"transactionID"`
					ExpiresAt     time.Time `json:"expiresAt"`
				}{out.State, out.Nonce, out.TransactionID, out.ExpiresAt})
				return
			}
			if formPost != validFormPostCorrelation(out.FormPostCorrelation) || !formPost && out.FormPostCorrelation.Token() != "" {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if formPost {
				// The transaction's correlation, scoped to the form_post
				// callback path, expiring with the transaction and at most in
				// five minutes; it is never renewed.
				now := c.Now()
				expires := out.ExpiresAt
				if limit := now.Add(5 * time.Minute); limit.Before(expires) {
					expires = limit
				}
				// #nosec G124 -- the frontchannel cookie is Secure, HttpOnly and host-only; SameSite=None is required so the provider's cross-site form POST carries it, and it is scoped to the form_post callback path for at most five minutes.
				cookie, err := frontchannel.Attributes(now, expires)
				if err != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				cookie.Value = out.FormPostCorrelation.Token()
				w.Header().Add("Set-Cookie", cookie.String())
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(struct {
				RedirectURI   string    `json:"redirectURI"`
				TransactionID string    `json:"transactionID"`
				ExpiresAt     time.Time `json:"expiresAt"`
			}{out.RedirectURI.String(), out.TransactionID, out.ExpiresAt})
		},
	})
	if err != nil {
		return nil, err
	}
	return &custodyHandler{next: pipeline}, nil
}

// Custody must enclose the real pipeline, including any trusted middleware
// short circuit; binding cannot replace cleanup with an opaque outer wrapper.
type custodyHandler struct{ next http.Handler }

func (h *custodyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		h.next.ServeHTTP(w, r)
		return
	}
	owner := &callbackOwner{}
	defer func() { owner.parsed.Destroy() }()
	h.next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callbackKey{}, owner)))
}

func (h *custodyHandler) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if h == nil || h.next == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	next, err := identityhttp.WithOperationMiddleware(h.next, m)
	if err != nil {
		return nil, err
	}
	return &custodyHandler{next: next}, nil
}

// Format excludes borrowed resources, token custody and provider configuration.
func (Config) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("oauthhttp.Config(redacted)")) }
func (Config) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (Config) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

// validPopupComposition requires popup start, callback and completion to be
// selected together over one provider profile, origin and original browser
// custody: a popup start nothing can complete, or a completion for starts this
// composition never issues, is refused.
func validPopupComposition(c FeatureConfig) bool {
	popupStart := c.SigninStart != nil && c.SigninStart.PopupMode
	if c.PopupComplete == nil {
		return !popupStart && (c.Callback == nil || c.Callback.Signin == nil || missing(c.Callback.Signin.Popup))
	}
	p := c.PopupComplete
	if !popupStart || c.Callback == nil || c.Callback.Signin == nil || missing(c.Callback.Signin.Popup) {
		return false
	}
	start, callback := c.SigninStart, c.Callback
	return reflect.DeepEqual(p.Provider, start.Provider) && reflect.DeepEqual(p.Provider, callback.Provider) && p.Origin == start.Origin && p.Origin == callback.Origin && p.FlowCookie == start.FlowCookie && p.FlowCookie == callback.Signin.FlowCookie && reflect.DeepEqual(p.Device, start.Device) && reflect.DeepEqual(p.Device, callback.Signin.Device) && p.Cookie == callback.Cookie && p.CSRFCookie == callback.Signin.CSRFCookie && p.Audience == callback.Signin.Audience && slices.Equal(p.CallbackAllowlist, start.CallbackAllowlist) && slices.Equal(p.CallbackAllowlist, callback.CallbackAllowlist)
}

// validFormPostComposition pairs each form_post start with the form-post
// callback over one provider profile, origin and callback allowlist: a
// form_post signin-start with its Complete, and a form_post link-start with
// its Link and the form_post link callback at GET /v1/oauth/callback, which
// must use the same session cookie and native link owner.
// sameFormPostLink reports whether both routes borrow one comparable native
// link owner; an owner of a non-comparable type cannot be proved shared.
func sameFormPostLink(a, b oauth.FormPostLink) bool {
	if a == nil || b == nil || !reflect.TypeOf(a).Comparable() || !reflect.TypeOf(b).Comparable() {
		return false
	}
	return a == b
}

func validFormPostComposition(c FeatureConfig) bool {
	signin := c.SigninStart != nil && c.SigninStart.Provider.ResponseMode == "form_post"
	link := c.LinkStart != nil && c.LinkStart.Provider.ResponseMode == "form_post"
	linkCallback := c.Callback != nil && c.Callback.Provider.ResponseMode == "form_post"
	f := c.FormPostCallback
	if f == nil {
		return !signin && !link && !linkCallback
	}
	if !signin && !link || signin == missing(f.Complete) || link == missing(f.Link) || link != linkCallback {
		return false
	}
	if signin && (!reflect.DeepEqual(f.Provider, c.SigninStart.Provider) || f.Origin != c.SigninStart.Origin || !slices.Equal(f.CallbackAllowlist, c.SigninStart.CallbackAllowlist)) {
		return false
	}
	if link {
		l, back := c.LinkStart, c.Callback
		if !reflect.DeepEqual(f.Provider, l.Provider) || !reflect.DeepEqual(f.Provider, back.Provider) || f.Origin != l.Origin || f.Origin != back.Origin || f.Cookie != l.Cookie || f.Cookie != back.Cookie || !slices.Equal(f.CallbackAllowlist, l.CallbackAllowlist) || !slices.Equal(f.CallbackAllowlist, back.CallbackAllowlist) || !sameFormPostLink(f.Link, back.FormPostLink) {
			return false
		}
	}
	return true
}
