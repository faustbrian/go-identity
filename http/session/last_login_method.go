package sessionhttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// LastLoginMethodConfig explicitly selects the advisory host-cookie profile.
// Codec must be the same notice-gated cookie owner as the selected signin.
// Sessions must use the active primary, not a read cache. It is consulted only
// for Clear. Rate is shared with the other safe routes. Clear uses the exact
// allowed HTTPS origins and 1..16 distinct currently retained CSRF keys. Now
// must be a prompt concurrency-safe clock. MaximumDuration is 1ms..30s.
// Dependencies are borrowed and must outlive the handlers.
type LastLoginMethodConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Rate            *identityhttp.SafeRateLimiter
	Cookie          session.CookiePolicy
	Codec           *session.LastLoginMethodCookieCodec
	TrustedOrigins  []identityhttp.Origin
	CSRFKeys        []session.CSRFKey
	Now             func() time.Time
	MaximumDuration time.Duration
}

type lastMethodRoute struct{ id, path, method string }

const lastMethodCheck = "identity.session.last-method-check"

// NewLastLoginMethodFeature selects GET for Get and Check, and POST for Clear.
// Reads use only the validated display cookie and shared IP rate, including
// before signin. Wrong-scope, expired and absent hints are all unavailable.
// Clear requires the active primary browser session, exact Origin and current
// synchronizer; it never mutates the session or writes any durable state.
// Check takes exactly one method query field. Clear takes JSON {}. No handler
// accepts a bearer, idempotency key or request-body alternative. This feature
// does not record signins itself. Combine Operations with other identity/session
// operations under one feature ID. Construction performs no owner IO.
func NewLastLoginMethodFeature(c LastLoginMethodConfig) (identityhttp.Feature, error) {
	if !c.Sessions.Configured() || !c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || len(c.CSRFKeys) < 1 || len(c.CSRFKeys) > 16 {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	keys := make(map[uint32]session.CSRFKey, len(c.CSRFKeys))
	for _, key := range c.CSRFKeys {
		if v := key.Version(); v == 0 || keys[v].Version() != 0 {
			return identityhttp.Feature{}, identityhttp.ErrInvalidInput
		}
		keys[key.Version()] = key
	}
	primary, err := c.Cookie.DeletionAttributes()
	hint, hintErr := c.Codec.ClearAttributes()
	if err != nil || hintErr != nil || primary.Name == hint.Name {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	c.CSRFKeys, c.TrustedOrigins = nil, nil // owners retain validated immutable policy only
	routes := [...]lastMethodRoute{
		{"identity.session.last-method-get", "/v1/session/last-method-get", http.MethodGet},
		{lastMethodCheck, "/v1/session/last-method-check", http.MethodGet},
		{"identity.session.last-method-clear", "/v1/session/last-method-clear", http.MethodPost},
	}
	operations := make([]identityhttp.OperationDescriptor, 0, len(routes))
	for _, route := range routes {
		handler, err := newLastMethodHandler(c, route, network, decoder, origins, keys, primary.Name, hint)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		csrf := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
		if route.method == http.MethodPost {
			csrf = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: route.id, Handler: handler, CSRF: csrf, MaximumSerializedBytes: 512})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = lastMethodWire(route, primary.Name)
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/session", Operations: operations})
}

type lastMethodState struct {
	facts      identityhttp.NetworkFacts
	credential session.Credential
	csrf       session.CSRFToken
	caller     session.GetResult
	wire       string
	method     session.LoginMethodID
}

func newLastMethodHandler(c LastLoginMethodConfig, route lastMethodRoute, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, origins *identityhttp.OriginGuard, keys map[uint32]session.CSRFKey, sessionCookie string, hint http.Cookie) (http.Handler, error) {
	clear := route.method == http.MethodPost
	reject := func(w http.ResponseWriter, _ *http.Request, err error) {
		w.Header().Del("Set-Cookie")
		failure := getFailure{status: http.StatusServiceUnavailable, code: "unavailable"}
		var selected getFailure
		if errors.As(err, &selected) {
			failure = selected
		} else if errors.Is(err, identityhttp.ErrInvalidInput) {
			failure = getFailure{status: http.StatusBadRequest, code: "invalid_request"}
		}
		if failure.allow != "" {
			w.Header().Set("Allow", failure.allow)
		}
		if failure.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(int64((failure.retry+time.Second-1)/time.Second), 10))
		}
		response(w, failure.status, `{"error":"`+failure.code+`"}`)
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[lastMethodState]{
		MaximumDuration: c.MaximumDuration,
		Reject:          reject,
		Decode: func(r *http.Request) (s lastMethodState, err error) {
			if r.URL.Path != route.path || r.URL.EscapedPath() != route.path {
				return s, getFailure{status: http.StatusNotFound, code: "not_found"}
			}
			if r.Method != route.method {
				return s, getFailure{status: http.StatusMethodNotAllowed, code: "method_not_allowed", allow: route.method}
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = network.Resolve(r)
			if err != nil {
				var invalid identityhttp.DecodeError
				if !errors.As(err, &invalid) {
					return s, identityhttp.ErrUnavailable
				}
			}
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant {
				return s, getFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
			}
			if s.facts.Scheme() != "https" {
				return s, identityhttp.ErrInvalidInput
			}
			if route.id == lastMethodCheck {
				values, err := decoder.Query(r)
				if err != nil || len(values) != 1 || len(values["method"]) != 1 || len(values.Get("method")) < 1 || len(values.Get("method")) > 64 {
					return s, identityhttp.ErrInvalidInput
				}
				s.method = session.LoginMethodID(values.Get("method"))
			} else if r.URL.RawQuery != "" {
				return s, identityhttp.ErrInvalidInput
			}
			if !clear && (r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Body != nil && r.Body != http.NoBody) {
				return s, identityhttp.ErrInvalidInput
			}
			value, present, err := decoder.CookieBearer(r, hint.Name, identityhttp.HeaderOptional)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if !clear {
				if present {
					s.wire = value.Token()
				}
				return s, nil
			}
			if _, err := origins.Check(r); err != nil {
				return s, getFailure{status: http.StatusForbidden, code: "origin_denied"}
			}
			if _, err := identityhttp.DecodeJSON[struct{}](decoder, r); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.csrf, err = lastMethodCSRF(r)
			if err != nil {
				return s, err
			}
			value, present, err = decoder.CookieBearer(r, sessionCookie, identityhttp.HeaderOptional)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if !present {
				return s, getFailure{status: http.StatusForbidden, code: "denied"}
			}
			token, err := session.ParseToken(value.Token())
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.credential, err = session.NewCredential(session.CredentialCookie, token)
			return s, err
		},
		Authenticate: func(r *http.Request, s lastMethodState) (lastMethodState, error) {
			if !clear {
				return s, nil
			}
			result, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.facts.TenantID(), Credential: s.credential})
			if err != nil {
				return s, identityhttp.ErrUnavailable
			}
			if !result.Authenticated {
				return s, getFailure{status: http.StatusForbidden, code: "denied"}
			}
			s.caller = result
			return s, nil
		},
		Admit: func(r *http.Request, s lastMethodState) error {
			owner, err := s.caller.Session.Bindings()
			if clear && err != nil {
				return identityhttp.ErrUnavailable
			}
			admitted, err := c.Rate.Admit(r.Context(), s.facts, route.id, owner.UserID)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: admitted.RetryAfter}
			}
			if err != nil || !admitted.Allowed || r.Context().Err() != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s lastMethodState) {
			now := c.Now()
			if r.Context().Err() != nil || now.IsZero() || clear && s.caller.ValidateAt(now) != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if clear {
				if err := authorizeLastMethodClear(s, keys); err != nil {
					reject(w, r, err)
					return
				}
				if r.Context().Err() != nil || s.caller.ValidateAt(c.Now()) != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				w.Header().Set("Set-Cookie", hint.String())
				response(w, http.StatusOK, `{"cleared":true}`)
				return
			}
			method, _ := c.Codec.Read(r.Context(), now, s.facts.TenantID(), s.facts.Origin(), s.wire)
			lastMethodReadStep()
			if r.Context().Err() != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if route.id == lastMethodCheck {
				response(w, http.StatusOK, `{"matches":`+strconv.FormatBool(method != "" && method == s.method)+`}`)
				return
			}
			body, _ := json.Marshal(struct {
				Method session.LoginMethodID `json:"method,omitempty"`
			}{method})
			response(w, http.StatusOK, string(body))
		},
	})
}

// lastMethodReadStep runs just after an advisory read decodes the hint and
// before the request's context is checked again. It does nothing in
// production; tests replace it to end the request inside that window.
var lastMethodReadStep = func() {}

func lastMethodCSRF(r *http.Request) (session.CSRFToken, error) {
	seen, wire := false, ""
	for k, values := range r.Header {
		if !strings.EqualFold(k, "X-CSRF-Token") {
			continue
		}
		if seen || len(values) != 1 {
			return session.CSRFToken{}, identityhttp.ErrInvalidInput
		}
		seen, wire = true, values[0]
	}
	token, err := session.ParseCSRFToken(wire)
	if err != nil {
		return session.CSRFToken{}, getFailure{status: http.StatusForbidden, code: "denied"}
	}
	return token, nil
}

func authorizeLastMethodClear(s lastMethodState, keys map[uint32]session.CSRFKey) error {
	record, err := s.caller.Session.Bindings()
	state := s.caller.Session.CSRFState()
	stored, storedErr := state.Bindings()
	binding := session.CSRFBinding{TenantID: s.facts.TenantID(), SessionID: record.SessionID, SessionVersion: record.Version}
	// This only authorizes deletion of a browser-local display hint. The
	// standalone synchronizer comparison must never authorize durable work.
	if err != nil || storedErr != nil || record.TenantID != binding.TenantID || state.Check(binding, s.csrf, keys[stored.KeyVersion]) != nil {
		return getFailure{status: http.StatusForbidden, code: "denied"}
	}
	return nil
}
