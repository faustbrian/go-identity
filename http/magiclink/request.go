// Package magiclinkhttp provides explicitly selected magic-link HTTP operations.
// It supplies no UI and imports no native database adapter.
package magiclinkhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/session"
)

// RequestService borrows native request processing and its frozen address parser.
// Normalization must perform no recipient lookup. Request independently owns
// browser custody, eligibility, risk, issuance and atomic encrypted delivery.
type RequestService interface {
	Request(context.Context, magiclink.RequestRequest) (magiclink.RequestResult, error)
	RequestRateSource(context.Context, email.AddressInput) (string, error)
}

// RequestConfig selects only request initiation. CallbackURL is a fixed allowed
// HTTPS destination, not a redirect. Service and Rate are concurrent-safe borrowed
// owners that must outlive requests. MaximumDuration is 1ms..30s; inbound deadlines
// win. The existing __Host-identity_flow cookie is required, but only the native
// workflow authenticates its current custody. Device must match the selected
// original-flow initializer's signed browser correlation profile. Now is a
// prompt trusted clock. A device signal is not MFA or authentication authority.
// Construction performs no IO.
type RequestConfig struct {
	Network         identityhttp.NetworkConfig
	Service         RequestService
	Rate            *identityhttp.AuthRateLimiter
	Origin          identityhttp.Origin
	CallbackURL     string
	ActorID         identity.ActorID
	PolicyRevision  authorization.Revision
	Device          session.BrowserDeviceConfig
	Now             func() time.Time
	MaximumDuration time.Duration
	// DeliveryLocale selects email template ordering. Nil ignores language hints.
	DeliveryLocale *RequestDeliveryLocaleConfig
	// Localization adds public error text without changing native outcomes or delivery.
	Localization *RequestLocalizationConfig
}

// RequestResponse acknowledges accepted processing, never recipient eligibility
// or delivery. Once native work is entered, CommandID retains the original
// attempt for proof-free recovery; known native results replace it with the
// original journal command. Unknown does not authorize a new request key.
type RequestResponse struct {
	Accepted      bool               `json:"accepted"`
	CommitOutcome string             `json:"commitOutcome"`
	CommandID     identity.CommandID `json:"commandID,omitempty"`
	Error         string             `json:"error,omitempty"`
}
type attemptKey struct{}
type requestAttempt struct {
	out     RequestResponse
	captcha []byte
}

const maximumRequestCaptchaBytes = 8192

type requestState struct {
	facts     identityhttp.NetworkFacts
	request   magiclink.RequestRequest
	canonical string
}
type failure struct {
	status int
	code   string
	retry  time.Duration
}

func (failure) Error() string { return "identity.magiclink.http.denied" }
func attempt(r *http.Request) *requestAttempt {
	return r.Context().Value(attemptKey{}).(*requestAttempt)
}

// nativeRequestStep runs on the composed native request before it is
// validated. It is a no-op outside tests.
var nativeRequestStep = func(r magiclink.RequestRequest) magiclink.RequestRequest { return r }

func bounded(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for _, b := range []byte(s) {
		if b < 33 || b > 126 {
			return false
		}
	}
	return true
}
func outcome(o identity.CommitOutcome) string {
	switch o {
	case identity.CommitOutcomeCommitted:
		return "committed"
	case identity.CommitOutcomeNotCommitted:
		return "not_committed"
	case identity.CommitOutcomeConflict:
		return "conflict"
	case identity.CommitOutcomeInProgress:
		return "in_progress"
	}
	return "unknown"
}
func rateError(out identityhttp.AuthRateResult, err error) error {
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return failure{429, "rate_limited", out.RetryAfter}
	}
	if err != nil || !out.Allowed {
		return identityhttp.ErrUnavailable
	}
	return nil
}

// NewRequestHandler selects POST /v1/magic-link/request only. Closed JSON
// requires commandID, email, intent, callbackURL and preAuthID, with exactly one
// Idempotency-Key and browser-flow cookie. Tenant, actor, origin and network are
// derived from trusted configuration/request facts, never JSON. It neither
// sends mail, issues a session, redirects nor retries native work.
func NewRequestHandler(c RequestConfig) (http.Handler, error) {
	return NewRequestHandlerWithMiddleware(c, nil)
}

// NewRequestHandlerWithMiddleware binds actual decode, normalization, admission
// and native-call phases. Hooks cannot replace private input or grant authority.
func NewRequestHandlerWithMiddleware(c RequestConfig, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	return newRequestHandler(c, m, nil)
}

func newRequestHandler(c RequestConfig, m []identityhttp.MiddlewareDescriptor, captcha magiclink.CaptchaRequester) (http.Handler, error) {
	if c.Service == nil || c.Rate == nil || !c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || c.PolicyRevision == 0 {
		return nil, identityhttp.ErrInvalidInput
	}
	if !validActorID(c.ActorID) {
		return nil, identityhttp.ErrInvalidInput
	}
	u, err := url.Parse(c.CallbackURL)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || strings.Contains(c.CallbackURL, "#") || !bounded(c.CallbackURL, 2048) {
		return nil, identityhttp.ErrInvalidInput
	}
	replay := requestReplayProbe(c.Service, captcha)
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	devices, err := session.NewBrowserDeviceCodec(c.Device)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	caller := func(tenant identity.TenantID, correlation string) authorization.DecisionContext {
		return authorization.DecisionContext{CorrelationID: correlation, PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)}, Action: "identity.magic-link.request", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.magic-link.request"}}}
	}
	deliveryLocale, err := newRequestDeliveryLocaleSelector(c.DeliveryLocale)
	if err != nil {
		return nil, err
	}
	var localization *requestLocalization
	if c.Localization != nil {
		localization, err = newRequestLocalization(*c.Localization)
		if err != nil {
			return nil, err
		}
	}
	reject := func(w http.ResponseWriter, r *http.Request, err error) {
		a := attempt(r)
		a.out.Accepted = false
		f := failure{status: 503, code: "unavailable"}
		if errors.Is(err, identityhttp.ErrInvalidInput) {
			f = failure{status: 400, code: "invalid_request"}
		}
		var specific failure
		if errors.As(err, &specific) {
			f = specific
		}
		if f.status == 405 {
			w.Header().Set("Allow", http.MethodPost)
		}
		if f.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(f.retry, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
		}
		a.out.Error = f.code
		if localization.writeError(w, r, f.status, a.out) {
			return
		}
		w.WriteHeader(f.status)
		_ = json.NewEncoder(w).Encode(a.out)
	}
	p, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[requestState]{MaximumDuration: c.MaximumDuration, Middleware: m, Reject: reject,
		Decode: func(r *http.Request) (requestState, error) {
			var s requestState
			if r.URL.Path != "/v1/magic-link/request" || r.URL.EscapedPath() != r.URL.Path {
				return s, failure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, failure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			key, e := decoder.RequiredIdempotencyKey(r)
			if e != nil {
				return s, identityhttp.ErrInvalidInput
			}
			for name := range r.Header {
				if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Proxy-Authorization") || strings.EqualFold(name, "X-CSRF-Token") {
					return s, identityhttp.ErrInvalidInput
				}
			}
			facts, e := network.Resolve(r)
			if e != nil || facts.Realm() != identityhttp.RealmTenant {
				return s, failure{status: 421, code: "misdirected_request"}
			}
			if facts.Scheme() != "https" {
				return s, failure{status: 403, code: "https_required"}
			}
			if _, e = origin.Check(r); e != nil {
				return s, failure{status: 403, code: "origin_denied"}
			}
			cookie, e := decoder.RequiredCookieBearer(r, "__Host-identity_flow")
			if e != nil {
				return s, identityhttp.ErrInvalidInput
			}
			deviceCookie, e := decoder.RequiredCookieBearer(r, "__Host-identity_device")
			if e != nil {
				return s, identityhttp.ErrInvalidInput
			}
			device, e := devices.Resolve(r.Context(), c.Now(), facts.TenantID(), facts.Origin(), deviceCookie.Token())
			if e != nil {
				return s, identityhttp.ErrInvalidInput
			}
			body, e := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			requiredFields := 5
			if captcha != nil {
				requiredFields++
				defer clear(body["captchaToken"])
			}
			if e != nil || len(body) != requiredFields {
				return s, identityhttp.ErrInvalidInput
			}
			var command, rawEmail, intent, callback, flow string
			for name, dst := range map[string]*string{"commandID": &command, "email": &rawEmail, "intent": &intent, "callbackURL": &callback, "preAuthID": &flow} {
				raw, ok := body[name]
				if !ok || string(raw) == "null" || json.Unmarshal(raw, dst) != nil {
					return s, identityhttp.ErrInvalidInput
				}
			}
			id, e := identity.ParseCommandID(command)
			if e != nil || callback != c.CallbackURL {
				return s, identityhttp.ErrInvalidInput
			}
			preAuth, e := identity.ParsePreAuthTransactionID(flow)
			if e != nil {
				return s, identityhttp.ErrInvalidInput
			}
			var selected magiclink.Intent
			switch intent {
			case "signin-only":
				selected = magiclink.SignInOnly
			case "signup-if-allowed":
				selected = magiclink.SignupIfAllowed
			default:
				return s, identityhttp.ErrInvalidInput
			}
			correlation, e := identity.NewCommandID()
			if e != nil {
				return s, identityhttp.ErrUnavailable
			}
			locales, e := deliveryLocale.selectLocales(r.Header)
			if e != nil {
				return s, e
			}
			s.facts = facts
			s.request = magiclink.RequestRequest{TenantID: facts.TenantID(), CommandID: id, Email: email.AddressInput(rawEmail), Intent: selected, Callback: callback, IdempotencyKey: key, PreAuthID: preAuth, Cookie: cookie, Caller: caller(facts.TenantID(), string(correlation)), Origin: string(c.Origin), Network: facts.ClientIP().String(), Device: device.DeviceID()}
			s.request.DeliveryLocales = locales
			s.request = nativeRequestStep(s.request)
			if s.request.Validate() != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if captcha != nil {
				var token string
				if json.Unmarshal(body["captchaToken"], &token) != nil || len(token) == 0 || len(token) > maximumRequestCaptchaBytes {
					return s, identityhttp.ErrInvalidInput
				}
				attempt(r).captcha = []byte(token)
			}
			return s, nil
		},
		Authenticate: func(r *http.Request, s requestState) (requestState, error) {
			if e := rateError(c.Rate.AdmitDeliveryIP(r.Context(), s.facts, "identity.magic-link.request")); e != nil {
				return s, e
			}
			canonical, e := c.Service.RequestRateSource(r.Context(), s.request.Email)
			if e != nil || r.Context().Err() != nil {
				return s, identityhttp.ErrUnavailable
			}
			s.canonical = canonical
			return s, nil
		},
		Admit: func(r *http.Request, s requestState) error {
			// Authenticate already charged the IP bucket. An exact keyed
			// replay of a committed request only returns its immutable
			// receipt, so it skips the destination bucket. A probe error or
			// any other answer pays that bucket as a new request does.
			if replay != nil {
				if replayed, err := replay(r.Context(), s.request, attempt(r).captcha); err == nil && replayed {
					return nil
				}
			}
			return rateError(c.Rate.AdmitDeliveryIdentifier(r.Context(), s.facts, identityhttp.AuthRateRequest{OperationID: "identity.magic-link.request", Identifier: s.canonical}))
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s requestState) {
			a := attempt(r)
			a.out.CommandID = s.request.CommandID
			a.out.CommitOutcome = "unknown"
			var result magiclink.RequestResult
			var e error
			if captcha == nil {
				result, e = c.Service.Request(r.Context(), s.request)
			} else {
				result, e = captcha.RequestWithCaptcha(r.Context(), magiclink.CaptchaRequest{Request: s.request, CaptchaToken: a.captcha})
			}
			if result.Validate() != nil {
				var disabled magiclink.SignupDisabledError
				if s.request.Intent == magiclink.SignupIfAllowed && result == (magiclink.RequestResult{}) && errors.As(e, &disabled) && r.Context().Err() == nil {
					a.out.CommitOutcome = "none"
					reject(w, r, failure{status: http.StatusForbidden, code: "signup_disabled"})
					return
				}
				// The native owner refused the origin, callback or browser
				// flow before any command exists. A retry can never succeed,
				// so it is a definite refusal, not an outage. A plain
				// ForbiddenError may follow a reserved key and stays unknown.
				if _, refused := errors.AsType[magiclink.FlowRefusedError](e); result == (magiclink.RequestResult{}) && refused && r.Context().Err() == nil {
					a.out.CommitOutcome = "none"
					reject(w, r, failure{status: http.StatusForbidden, code: "denied"})
					return
				}
				if _, conflict := errors.AsType[identity.ConflictError](e); (deliveryLocale != nil || captcha != nil) && conflict && r.Context().Err() == nil {
					a.out.CommitOutcome = "conflict"
					reject(w, r, failure{status: http.StatusConflict, code: "conflict"})
					return
				}
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			a.out.CommandID = result.CommandID
			a.out.CommitOutcome = outcome(result.Outcome)
			if rejecter, ok := captcha.(RequestCaptchaRejecter); ok && captcha != nil && e != nil && result.Outcome == identity.CommitOutcomeNotCommitted && rejecter.CaptchaRejected(e) && r.Context().Err() == nil {
				// The provider rejected the token before any request effect and
				// the key is usable again at once: retry it with a new token.
				reject(w, r, failure{status: http.StatusForbidden, code: "captcha_rejected"})
				return
			}
			if refuser, ok := c.Service.(RequestRiskRefuser); ok && e != nil && result.Outcome == identity.CommitOutcomeNotCommitted && r.Context().Err() == nil {
				// The risk policy refused it definitely, before any request
				// effect, and the refusal is final for its Idempotency-Key.
				if retry, refused := refuser.RiskRefusal(e); refused && retry > 0 {
					reject(w, r, failure{status: http.StatusTooManyRequests, code: "rate_limited", retry: retry})
					return
				} else if refused {
					reject(w, r, failure{status: http.StatusForbidden, code: "denied"})
					return
				}
			}
			// An outcome not known yet, or a command still running, is 202 with
			// the original command: repeat it with the same key, never start a
			// new request. It wins over a non-definite error such as an outage;
			// 503 stays for an outage with no known outcome.
			if result.CommandID == s.request.CommandID {
				if code, retry, ok := magicLinkPending(result.Outcome, time.Second, e); ok {
					if code == "in_progress" {
						// A running command always carries a retry hint, so a
						// zero owner hint cannot invite a tight retry loop.
						retry = max(retry, time.Second)
					}
					a.out.CommitOutcome = code
					reject(w, r, failure{status: http.StatusAccepted, code: code, retry: retry})
					return
				}
			}
			if e != nil || r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			switch result.Outcome {
			case identity.CommitOutcomeCommitted:
				a.out.Accepted = true
				w.WriteHeader(200)
				_ = json.NewEncoder(w).Encode(a.out)
			case identity.CommitOutcomeConflict:
				reject(w, r, failure{status: 409, code: "conflict"})
			case identity.CommitOutcomeNotCommitted:
				reject(w, r, failure{status: 403, code: "denied"})
			default:
				reject(w, r, identityhttp.ErrUnavailable)
			}
		},
	})
	if err != nil {
		return nil, err
	}
	return &requestPipeline{pipeline: p}, nil
}

// KeyedRequestReplayer is the optional read-only probe of a native Request
// owner. It reports true only when the request's idempotency key maps, under
// the same intent and the same original browser, to a committed request whose
// replay can never issue anything new, and it answers identically for every
// address. The handler then skips only the destination bucket for that exact
// replay; the IP bucket is always charged first, and Request still replays and
// authenticates the original request itself.
type KeyedRequestReplayer interface {
	KeyedRequestReplay(context.Context, magiclink.RequestRequest) (bool, error)
}

// KeyedCaptchaRequestReplayer is KeyedRequestReplayer for a CAPTCHA-selected
// owner. The token is not part of the matched intent, and the probe never
// verifies or charges it.
type KeyedCaptchaRequestReplayer interface {
	KeyedCaptchaRequestReplay(context.Context, magiclink.CaptchaRequest) (bool, error)
}

// requestReplayProbe selects the probe of the same owner Handle calls. Owners
// without one keep every request charged.
func requestReplayProbe(service RequestService, captcha magiclink.CaptchaRequester) func(context.Context, magiclink.RequestRequest, []byte) (bool, error) {
	if captcha != nil {
		if probe, ok := captcha.(KeyedCaptchaRequestReplayer); ok {
			return func(ctx context.Context, r magiclink.RequestRequest, token []byte) (bool, error) {
				return probe.KeyedCaptchaRequestReplay(ctx, magiclink.CaptchaRequest{Request: r, CaptchaToken: token})
			}
		}
		return nil
	}
	if probe, ok := service.(KeyedRequestReplayer); ok {
		return func(ctx context.Context, r magiclink.RequestRequest, _ []byte) (bool, error) {
			return probe.KeyedRequestReplay(ctx, r)
		}
	}
	return nil
}
