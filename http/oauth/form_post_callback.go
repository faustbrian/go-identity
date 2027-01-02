package oauthhttp

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// formPostCallbackOperation is the v1 catalog operation and route identity.
const formPostCallbackOperation = "identity.oauth.callback-form-post"

// FormPostCallbackConfig selects existing-account signin completion for one
// form_post provider at POST /v1/oauth/callback/form-post. Complete is the
// borrowed concurrency-safe native owner. Cookie, CSRFCookie and Audience
// describe the issued session exactly as the query callback does. The
// transaction's correlation arrives only in the path-scoped frontchannel
// cookie a form_post signin-start issued; a flow bearer there is refused.
// Rate is the shared provider owner. MaximumDuration is 1ms..30s. Construction performs no IO.
type FormPostCallbackConfig struct {
	Network           identityhttp.NetworkConfig
	Provider          oauth.ProviderProfile
	Complete          oauth.FormPostSignin
	Rate              *identityhttp.AuthRateLimiter
	Cookie            session.CookiePolicy
	CSRFCookie        session.CSRFCookiePolicy
	Origin            identityhttp.Origin
	CallbackAllowlist []string
	Audience          string
	Now               func() time.Time
	MaximumDuration   time.Duration
	// MFAHandoff answers an enrolled user's OAuth MFA challenge like the
	// redirect callback's MFAHandoff.
	MFAHandoff bool
	// Link completes explicit account links of this provider. A callback
	// whose state names a form_post link transaction is attributed and sealed
	// by Link, never exchanged here: the handler answers 303 to GET
	// /v1/oauth/callback with the sealed result in the form_post link result
	// cookie, where the session-bearing browser completes the link. Nil
	// refuses link transactions. Complete may be nil when Link is set, and
	// then signin transactions are refused.
	Link oauth.FormPostLink
}

// Format redacts borrowed owners.
func (FormPostCallbackConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.FormPostCallbackConfig(redacted)"))
}

// MarshalJSON rejects implicit runtime composition export.
func (FormPostCallbackConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit runtime composition export.
func (FormPostCallbackConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type formPostCallbackState struct {
	facts   identityhttp.NetworkFacts
	request oauth.FormPostCallbackRequest
	source  oauth.CallbackRateContext
	// link and raw select the sealed link path with the exact form body.
	link bool
	raw  string
}

func (formPostCallbackState) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.formPostCallbackState(redacted)"))
}

// NewFormPostCallbackHandler selects only POST /v1/oauth/callback/form-post.
// The provider's authorization endpoint must share the issuer's origin, which
// the transport's CORSOAuthFormPostNavigation policy must name; construction
// fails otherwise. It requires exact HTTPS tenant, an Origin exactly the
// provider issuer's origin, application/x-www-form-urlencoded with a bounded body, and the
// path-scoped frontchannel correlation cookie. Idempotency-Key, header
// CSRF and query are refused. Provider/IP admission precedes native
// attribution and per-transaction admission. Native completion proves the
// front-channel ID token after one-use reservation and before exchange. Only
// a fresh exact commit redirects 303 to the original success callback with
// the session and synchronizer cookies; a provider denial redirects to the
// original error callback without credentials; every other outcome is a
// redacted no-store refusal.
//
// A provider whose page submits the form with Origin: null, as a
// no-referrer or sandboxed page does, cannot complete form_post here: the
// sender origin is required exactly.
func NewFormPostCallbackHandler(c FormPostCallbackConfig) (http.Handler, error) {
	if missing(c.Complete) && missing(c.Link) || !c.Rate.Configured() || c.Now == nil || c.Audience == "" || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	c.Provider.Scopes, c.Provider.Algorithms = slices.Clone(c.Provider.Scopes), slices.Clone(c.Provider.Algorithms)
	c.CallbackAllowlist = slices.Clone(c.CallbackAllowlist)
	issuer, err := url.Parse(c.Provider.Issuer)
	authorize, authorizeErr := url.Parse(c.Provider.AuthorizationEndpoint)
	if err != nil || authorizeErr != nil || c.Provider.ValidateFormPostCallback() != nil || c.Provider.RedirectURI != string(c.Origin)+formPostCallbackPath || len(c.CallbackAllowlist) == 0 {
		return nil, identityhttp.ErrInvalidInput
	}
	// The provider page that POSTs the form is served from the authorization
	// endpoint, so its origin is the only sender. It must be the issuer's
	// origin, which the transport's CORS navigation policy also names.
	providerOrigin := issuer.Scheme + "://" + issuer.Host
	if authorize.Scheme+"://"+authorize.Host != providerOrigin {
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
	frontchannel, err := session.NewFrontchannelCookiePolicy(formPostCallbackPath)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	flow, err := frontchannel.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	authentication, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	csrf, err := c.CSRFCookie.DeletionAttributes()
	if err != nil || strings.EqualFold(csrf.Name, authentication.Name) || strings.EqualFold(flow.Name, authentication.Name) || strings.EqualFold(flow.Name, csrf.Name) {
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
	bodyLimit := int64(3*c.Provider.MaxCodeBytes + 16<<10 + c.Provider.MaxTokenBytes)
	delivery := Config{Provider: c.Provider, Cookie: c.Cookie, Now: c.Now}
	selected := SigninCallbackConfig{CSRFCookie: c.CSRFCookie, Audience: c.Audience}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[formPostCallbackState]{MaximumDuration: c.MaximumDuration, Reject: formPostCallbackReject,
		Decode: func(r *http.Request) (s formPostCallbackState, err error) {
			if r.Method != http.MethodPost || r.URL.Path != formPostCallbackPath || r.URL.EscapedPath() != formPostCallbackPath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Scheme() != "https" || s.facts.Origin() != string(c.Origin) {
				return s, identity.ForbiddenError{}
			}
			// The provider's own page submits this form: its exact origin is
			// the only sender accepted. The original browser is proved by the
			// frontchannel correlation cookie, not by the sender.
			if origins := r.Header.Values("Origin"); len(origins) != 1 || origins[0] != providerOrigin {
				return s, identity.ForbiddenError{}
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			for name := range r.Header {
				if strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "Authorization") {
					return s, identityhttp.ErrInvalidInput
				}
			}
			media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || media != "application/x-www-form-urlencoded" || len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") {
				return s, identityhttp.ErrInvalidInput
			}
			correlation, _, err := decoder.CookieBearer(r, flow.Name, identityhttp.HeaderRequired)
			if err != nil || !validFormPostCorrelation(correlation) {
				return s, identity.ForbiddenError{}
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, bodyLimit+1))
			defer clear(body)
			if err != nil || len(body) == 0 || int64(len(body)) > bodyLimit {
				return s, identityhttp.ErrInvalidInput
			}
			callback, err := oauth.ParseFormPostCallback(r.Context(), string(body), c.Provider)
			r.Context().Value(sharedCallbackKey{}).(*sharedCallbackDelivery).parsed = callback
			if err != nil {
				return s, err
			}
			s.request = oauth.FormPostCallbackRequest{Callback: callback, TenantID: s.facts.TenantID(), Correlation: correlation, Origin: string(c.Origin), Network: s.facts.ClientIP().String()}
			if !missing(c.Link) {
				s.raw = string(body)
			}
			return s, s.request.Validate()
		},
		Authenticate: func(r *http.Request, s formPostCallbackState) (formPostCallbackState, error) {
			admission, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, formPostCallbackOperation, c.Provider.ID)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return s, providerRateFailure{retry: admission.RetryAfter}
			}
			if err != nil {
				return s, err
			}
			if !admission.Allowed {
				return s, identityhttp.ErrRateUnavailable
			}
			// Dispatch follows the stored transaction the state names, never
			// a request field: a link transaction is attributed by its own
			// correlation, anything else by the signin owner.
			if !missing(c.Link) {
				s.link, err = c.Link.FormPostLinkTransaction(r.Context(), s.request)
				if err != nil {
					return s, err
				}
				if s.link {
					s.source, err = c.Link.FormPostLinkCallbackRateSource(r.Context(), s.request)
					return s, err
				}
			}
			if missing(c.Complete) {
				return s, identity.ForbiddenError{}
			}
			s.source, err = c.Complete.FormPostCallbackRateSource(r.Context(), s.request)
			return s, err
		},
		Admit: func(r *http.Request, s formPostCallbackState) error {
			if s.source.ProviderID != c.Provider.ID {
				return identity.ForbiddenError{}
			}
			admission, err := c.Rate.AdmitProviderTransaction(r.Context(), s.facts, formPostCallbackOperation, s.source.ProviderID, s.source.TransactionID, s.source.Lifetime)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return providerRateFailure{retry: admission.RetryAfter}
			}
			if err == nil && !admission.Allowed {
				return identityhttp.ErrRateUnavailable
			}
			return err
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s formPostCallbackState) {
			owner := r.Context().Value(sharedCallbackKey{}).(*sharedCallbackDelivery)
			if owner.responseCommitted {
				return
			}
			if s.link {
				result, err := c.Link.SealFormPostLinkResult(r.Context(), s.request, s.raw)
				if err != nil {
					formPostCallbackReject(w, r, err)
					return
				}
				cookie, ok := formPostLinkResultSet(result)
				if !ok || r.Context().Err() != nil {
					formPostCallbackReject(w, r, identityhttp.ErrUnavailable)
					return
				}
				// The frontchannel correlation cookie is spent; the sealed
				// result is usable only with the session at the callback.
				target := string(c.Origin) + formPostLinkResultPath
				owner.cookies, owner.redirect, owner.ctx = []string{cookie, flow.String()}, target, r.Context()
				http.Redirect(w, r, target, http.StatusSeeOther)
				return
			}
			out, err := c.Complete.FormPostCallback(r.Context(), s.request)
			if err != nil {
				formPostCallbackReject(w, r, err)
				return
			}
			if out.MFA != nil {
				if !c.MFAHandoff {
					formPostCallbackReject(w, r, identityhttp.ErrUnavailable)
					return
				}
				handoff, target, current, err := callbackMFAHandoff(r.Context(), c.Now, *out.MFA)
				if err != nil || r.Context().Err() != nil {
					formPostCallbackReject(w, r, identityhttp.ErrUnavailable)
					return
				}
				// The frontchannel correlation cookie is spent here too.
				owner.cookies, owner.redirect, owner.ctx, owner.current = append(handoff, flow.String()), target, r.Context(), current
				http.Redirect(w, r, target, http.StatusSeeOther)
				return
			}
			cookies, current, err := signinCallbackDelivery(delivery, selected, s.request.TenantID, out)
			if err != nil {
				formPostCallbackReject(w, r, err)
				return
			}
			redirect, ok := out.Outcome.RedirectURI()
			if _, err := oauth.NewValidatedCallbackURL(redirect.String(), c.CallbackAllowlist); err != nil || !ok || r.Context().Err() != nil {
				formPostCallbackReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			// The frontchannel correlation cookie is spent on every delivered outcome.
			cookies = append(cookies, flow.String())
			owner.cookies, owner.redirect, owner.ctx, owner.current = cookies, redirect.String(), r.Context(), current
			http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
		},
	})
	if err != nil {
		return nil, err
	}
	return &sharedCallbackHandler{pipeline: pipeline}, nil
}

func formPostCallbackReject(w http.ResponseWriter, _ *http.Request, cause error) {
	status, code := http.StatusServiceUnavailable, "unavailable"
	var invalid identity.InvalidInputError
	var forbidden identity.ForbiddenError
	var conflict identity.ConflictError
	var native *oauth.Error
	var limited providerRateFailure
	switch {
	case errors.As(cause, &limited):
		status, code = http.StatusTooManyRequests, "rate_limited"
		retry := min(max(limited.retry, time.Second), time.Hour)
		w.Header().Set("Retry-After", fmt.Sprint(int64((retry+time.Second-1)/time.Second)))
	case errors.Is(cause, identityhttp.ErrInvalidInput), errors.As(cause, &invalid):
		status, code = http.StatusBadRequest, "invalid_request"
	case errors.As(cause, &forbidden):
		status, code = http.StatusForbidden, "denied"
	case errors.As(cause, &conflict):
		status, code = http.StatusConflict, "conflict"
	case errors.Is(cause, identityhttp.ErrRateLimited):
		status, code = http.StatusTooManyRequests, "rate_limited"
	case errors.As(cause, &native):
		if native.Kind() == oauth.InvalidInput {
			status, code = http.StatusBadRequest, "invalid_request"
		} else if native.Kind() == oauth.InvalidProof || native.Kind() == oauth.Refused {
			status, code = http.StatusForbidden, "denied"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "{\"error\":%q}\n", code)
}
