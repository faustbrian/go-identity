package oauthserverbase

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/felixge/httpsnoop"
)

const (
	sessionTokenOperation       = "identity.oauth-server.session-token"
	sessionTokenPath            = "/v1/oauth-server/session-token"
	maximumSessionTokenResponse = 32768
)

// SessionTokenFeatureConfig explicitly selects the private browser session-token
// operation, not a standard OAuth token grant or discovery capability. Sessions,
// Rate and Exchange are borrowed concurrent owners and must outlive requests.
// Exchange must call the actual native operation with the unchanged original
// input, reauthenticate the current browser and transactionally require current
// CSRF, consent, session and one-use proof authority. The preliminary HTTP read
// is solely subject discovery for rate.secret, never permission to issue a JWT.
// Network and origin policy are frozen at construction. Now must be prompt and
// concurrency-safe; MaximumDuration is 1ms..30s and earlier deadlines win.
// Construction performs no IO, starts no goroutines and owns no borrowed service.
type SessionTokenFeatureConfig struct {
	Sessions        *session.SessionService
	Rate            *identityhttp.KeyedSecretRateLimiter
	Network         identityhttp.NetworkConfig
	SessionCookie   session.CookiePolicy
	Origin          identityhttp.Origin
	Now             func() time.Time
	MaximumDuration time.Duration
	Exchange        func(context.Context, SessionTokenHTTPInput) (SessionTokenHTTPResult, error)
}

func (SessionTokenFeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverbase.SessionTokenFeatureConfig(redacted)")
}
func (SessionTokenFeatureConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (SessionTokenFeatureConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (SessionTokenFeatureConfig) LogValue() slog.Value {
	return slog.StringValue("oauthserverbase.SessionTokenFeatureConfig(redacted)")
}

// SessionTokenHTTPInput borrows original cookie, synchronizer, request-key and
// proof custody for one synchronous native exchange. TenantID and ClientIP come
// only from NetworkFacts, never body selectors or unauthenticated token claims.
// No preliminary actor or session projection can substitute for native checks.
// Do not retain, log or implicitly serialize this value. Copies alias Proof;
// the native operation moves it, and HTTP discards any untransferred remainder.
type SessionTokenHTTPInput struct {
	TenantID       identity.TenantID
	ClientIP       netip.Addr
	Origin         identityhttp.Origin
	Bearer         authentication.BearerCredential
	CSRF           session.CSRFToken
	IdempotencyKey identity.IdempotencyKey
	Proof          capability.Proof
	ProofCommandID identity.CommandID
	GrantID        string
}

func (SessionTokenHTTPInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverbase.SessionTokenHTTPInput(redacted)")
}
func (SessionTokenHTTPInput) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (SessionTokenHTTPInput) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (SessionTokenHTTPInput) LogValue() slog.Value {
	return slog.StringValue("oauthserverbase.SessionTokenHTTPInput(redacted)")
}

// SessionTokenHTTPResult retains the native operation's original durability and
// reveal-once JWT custody. Only an error-free, acknowledged first commitment may
// contain delivery fields. Replays carry Completion alone; unknown completion
// never grants delivery or permission to regenerate. The callback must return
// detached scopes and must not mutate them while HTTP consumes this result.
type SessionTokenHTTPResult struct {
	AccessToken oauth.SessionAccessJWT
	ExpiresAt   time.Time
	Scopes      []string
	Completion  oauth.Completion
}

func (SessionTokenHTTPResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverbase.SessionTokenHTTPResult(redacted)")
}
func (SessionTokenHTTPResult) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (SessionTokenHTTPResult) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (SessionTokenHTTPResult) LogValue() slog.Value {
	return slog.StringValue("oauthserverbase.SessionTokenHTTPResult(redacted)")
}

// NewSessionTokenFeature contributes only POST /v1/oauth-server/session-token.
// It requires the exact configured HTTPS tenant origin, one selected host-cookie
// bearer, X-CSRF-Token and original Idempotency-Key, and closed three-field JSON.
// It neither changes /oauth2/token nor enables a device or PostgreSQL dependency.
// Register the returned contribution explicitly with the ordinary HTTP builder.
// The server retains body closure, blocking-read and response-write deadlines.
func NewSessionTokenFeature(ctx context.Context, c SessionTokenFeatureConfig) (identityhttp.Feature, error) {
	if c.Exchange == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newPrivateSessionFeature(ctx, c, nil)
}

func newPrivateSessionFeature(ctx context.Context, c SessionTokenFeatureConfig, prepare sessionTokenPrepareCall) (identityhttp.Feature, error) {
	if ctx == nil || !c.Sessions.Configured() || !c.Rate.Configured() || c.Now == nil ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	path, operation := sessionTokenPath, sessionTokenOperation
	if prepare != nil {
		path, operation = sessionTokenPreparePath, sessionTokenPrepareOperation
	}
	if err := ctx.Err(); err != nil {
		return identityhttp.Feature{}, err
	}
	cookie, err := c.SessionCookie.DeletionAttributes()
	if err != nil {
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
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{
		Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[sessionTokenState]{
		MaximumDuration: c.MaximumDuration,
		Reject: func(w http.ResponseWriter, r *http.Request, err error) {
			failure := sessionTokenFailureFor(err)
			var completion *sessionTokenCompletion
			if r != nil {
				if attempt, ok := r.Context().Value(sessionTokenAttemptKey{}).(*sessionTokenAttempt); ok {
					completion = attempt.completion
				}
			}
			if failure.status == http.StatusMethodNotAllowed {
				w.Header().Set("Allow", http.MethodPost)
			}
			if failure.retry > 0 {
				retry := min(max(failure.retry, time.Second), time.Hour)
				w.Header().Set("Retry-After", strconv.FormatInt(int64((retry+time.Second-1)/time.Second), 10))
			}
			sessionTokenWrite(w, failure.status, sessionTokenResponse{Completion: completion, Error: failure.code})
		},
		Decode: func(r *http.Request) (s sessionTokenState, err error) {
			if r.URL.Path != path || r.URL.EscapedPath() != path {
				return s, sessionTokenFailure{status: http.StatusNotFound, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, sessionTokenFailure{status: http.StatusMethodNotAllowed, code: "method_not_allowed"}
			}
			if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.DecodeError{}
			}
			s.facts, err = network.Resolve(r)
			if err != nil {
				var invalid identityhttp.DecodeError
				if errors.As(err, &invalid) {
					return s, sessionTokenFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
				}
				return s, err
			}
			if s.facts.Realm() != identityhttp.RealmTenant || s.facts.TenantID() == "" || s.facts.Scheme() != "https" {
				return s, sessionTokenFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
			}
			if s.facts.Origin() != string(c.Origin) {
				return s, identityhttp.OriginError{}
			}
			if _, err := origins.CheckBound(r, c.Origin); err != nil {
				return s, err
			}
			bearer, _, err := decoder.CookieBearer(r, cookie.Name, identityhttp.HeaderRequired)
			if err != nil {
				return s, err
			}
			token, err := session.ParseToken(bearer.Token())
			if err != nil {
				return s, identityhttp.DecodeError{}
			}
			s.credential, err = session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				return s, identityhttp.DecodeError{}
			}
			key, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil {
				return s, err
			}
			synchronizer, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return s, err
			}
			s.input = SessionTokenHTTPInput{TenantID: s.facts.TenantID(), ClientIP: s.facts.ClientIP(),
				Origin: c.Origin, Bearer: bearer, CSRF: synchronizer, IdempotencyKey: key}
			if prepare != nil {
				err := decodeSessionTokenPrepareJSON(decoder, r)
				if err == nil && len(r.Trailer) != 0 {
					err = identityhttp.DecodeError{}
				}
				return s, err
			}
			wire, err := decodeSessionTokenJSON(decoder, r)
			if err != nil {
				return s, err
			}
			r.Context().Value(sessionTokenAttemptKey{}).(*sessionTokenAttempt).proof = wire.Proof
			s.input.Proof, s.input.ProofCommandID, s.input.GrantID = wire.Proof, wire.ProofCommandID, wire.GrantID
			return s, nil
		},
		Authenticate: func(r *http.Request, s sessionTokenState) (sessionTokenState, error) {
			observed, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.input.TenantID, Credential: s.credential})
			if err != nil {
				return s, err
			}
			if !observed.Authenticated {
				return s, session.ErrUnauthenticated
			}
			if observed.ValidateAt(c.Now()) != nil {
				return s, identityhttp.ErrUnavailable
			}
			binding, err := observed.Session.Bindings()
			if err != nil || binding.TenantID != s.input.TenantID || binding.UserID == "" {
				return s, identityhttp.ErrUnavailable
			}
			s.observed, s.actor = observed, binding.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s sessionTokenState) error {
			if s.observed.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			admitted, err := c.Rate.Admit(r.Context(), s.facts, identityhttp.KeyedSecretRateRequest{
				OperationID: operation, UserID: s.actor, IdempotencyKey: s.input.IdempotencyKey,
			})
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return sessionTokenFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: admitted.RetryAfter}
			}
			if err != nil || !admitted.Allowed || s.observed.ValidateAt(c.Now()) != nil || r.Context().Err() != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s sessionTokenState) {
			if s.observed.ValidateAt(c.Now()) != nil {
				sessionTokenWrite(w, 503, sessionTokenResponse{Error: "unavailable"})
				return
			}
			if prepare != nil {
				handleSessionTokenPrepare(w, r, s, c.Now, prepare)
				return
			}
			out, err := c.Exchange(r.Context(), s.input)
			completion, committed := acknowledgePrivateSessionResult(w, r, out.Completion, err)
			if !committed {
				return
			}
			if out.Completion.Replayed {
				if _, err := out.AccessToken.Digest(); err == nil || !out.ExpiresAt.IsZero() || len(out.Scopes) != 0 {
					sessionTokenWrite(w, 503, sessionTokenResponse{Completion: completion, Error: "unavailable"})
					return
				}
				sessionTokenWrite(w, 200, sessionTokenResponse{Completion: completion})
				return
			}
			if !sessionTokenDeliveryCurrent(r.Context(), s, out, c.Now()) {
				sessionTokenWrite(w, 503, sessionTokenResponse{Completion: completion, Error: "unavailable"})
				return
			}
			wire, err := out.AccessToken.Reveal()
			if err != nil || len(wire) == 0 || len(wire) > 16384 {
				sessionTokenWrite(w, 503, sessionTokenResponse{Completion: completion, Error: "unavailable"})
				return
			}
			body, err := json.Marshal(sessionTokenResponse{Completion: completion, AccessToken: wire, TokenType: "Bearer", ExpiresAt: &out.ExpiresAt, Scopes: slices.Clone(out.Scopes)})
			if err != nil || len(body) > maximumSessionTokenResponse || !sessionTokenDeliveryCurrent(r.Context(), s, out, c.Now()) {
				clear(body)
				sessionTokenWrite(w, 503, sessionTokenResponse{Completion: completion, Error: "unavailable"})
				return
			}
			defer clear(body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		},
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "oauth-server/oidc", OperationID: operation, Handler: &sessionTokenHandler{pipeline: pipeline},
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: maximumSessionTokenResponse,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	if prepare != nil {
		op.Wire = privateSessionOperationWire(c.Origin, cookie.Name, true)
	} else {
		op.Wire = sessionTokenOperationWire(c, cookie.Name)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server/oidc", Operations: []identityhttp.OperationDescriptor{op}})
}

type sessionTokenState struct {
	facts      identityhttp.NetworkFacts
	input      SessionTokenHTTPInput
	credential session.Credential
	observed   session.GetResult
	actor      identity.UserID
}

func (sessionTokenState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverbase.sessionTokenState(redacted)")
}
func (sessionTokenState) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (sessionTokenState) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (sessionTokenState) LogValue() slog.Value {
	return slog.StringValue("oauthserverbase.sessionTokenState(redacted)")
}

type sessionTokenCompletion struct {
	Outcome   string             `json:"outcome"`
	CommandID identity.CommandID `json:"command_id"`
	Replayed  bool               `json:"replayed"`
}

type sessionTokenResponse struct {
	Completion  *sessionTokenCompletion `json:"completion,omitempty"`
	AccessToken string                  `json:"access_token,omitempty"`
	TokenType   string                  `json:"token_type,omitempty"`
	ExpiresAt   *time.Time              `json:"expires_at,omitempty"`
	Scopes      []string                `json:"scopes,omitempty"`
	Error       string                  `json:"error,omitempty"`
}

func sessionTokenCompletionOf(c oauth.Completion) (*sessionTokenCompletion, bool) {
	if c == (oauth.Completion{}) {
		return nil, true
	}
	if _, err := identity.ParseCommandID(string(c.CommandID)); err != nil {
		return nil, false
	}
	var outcome string
	switch c.Outcome {
	case identity.CommitOutcomeInvalid:
		outcome = "none"
	case identity.CommitOutcomeNotCommitted:
		outcome = "not_committed"
	case identity.CommitOutcomeCommitted:
		outcome = "committed"
	case identity.CommitOutcomeUnknown:
		outcome = "unknown"
	case identity.CommitOutcomeConflict:
		outcome = "conflict"
	case identity.CommitOutcomeInProgress:
		outcome = "in_progress"
	default:
		return nil, false
	}
	return &sessionTokenCompletion{Outcome: outcome, CommandID: c.CommandID, Replayed: c.Replayed}, true
}

// Neither private operation can project credential material until the native
// owner returns an acknowledged commitment. Keep the same failure and
// cancellation metadata for preparation and exchange.
func acknowledgePrivateSessionResult(w http.ResponseWriter, r *http.Request, result oauth.Completion, err error) (*sessionTokenCompletion, bool) {
	completion, valid := sessionTokenCompletionOf(result)
	if valid {
		r.Context().Value(sessionTokenAttemptKey{}).(*sessionTokenAttempt).completion = completion
	}
	if !valid || r.Context().Err() != nil || result.Outcome == identity.CommitOutcomeUnknown ||
		result.Outcome == identity.CommitOutcomeCommitted && err != nil {
		sessionTokenWrite(w, 503, sessionTokenResponse{Completion: completion, Error: "unavailable"})
		return nil, false
	}
	if result.Outcome == identity.CommitOutcomeConflict || result.Outcome == identity.CommitOutcomeInProgress {
		sessionTokenWrite(w, 409, sessionTokenResponse{Completion: completion, Error: completion.Outcome})
		return nil, false
	}
	if err != nil {
		failure := sessionTokenFailureFor(err)
		sessionTokenWrite(w, failure.status, sessionTokenResponse{Completion: completion, Error: failure.code})
		return nil, false
	}
	if result.Outcome != identity.CommitOutcomeCommitted {
		sessionTokenWrite(w, 503, sessionTokenResponse{Completion: completion, Error: "unavailable"})
		return nil, false
	}
	return completion, true
}

func sessionTokenDeliveryCurrent(ctx context.Context, s sessionTokenState, out SessionTokenHTTPResult, now time.Time) bool {
	if ctx.Err() != nil || now.IsZero() || s.observed.ValidateAt(now) != nil ||
		out.ExpiresAt.IsZero() || out.ExpiresAt.Location() != time.UTC || out.ExpiresAt.Nanosecond() != 0 ||
		!now.Before(out.ExpiresAt) || out.ExpiresAt.Sub(now) > 5*time.Minute || len(out.Scopes) == 0 || len(out.Scopes) > 16 {
		return false
	}
	seen := make(map[string]bool, len(out.Scopes))
	for _, scope := range out.Scopes {
		if len(scope) == 0 || len(scope) > 128 || seen[scope] {
			return false
		}
		seen[scope] = true
		for i := range scope {
			if scope[i] < 33 || scope[i] > 126 || scope[i] == '"' || scope[i] == '\\' {
				return false
			}
		}
	}
	return true
}

type sessionTokenFailure struct {
	status int
	code   string
	retry  time.Duration
}

func (sessionTokenFailure) Error() string { return "oauthserverbase: session token denied" }

func sessionTokenFailureFor(err error) sessionTokenFailure {
	var selected sessionTokenFailure
	if errors.As(err, &selected) {
		return selected
	}
	var decode identityhttp.DecodeError
	var csrf identityhttp.CSRFError
	var origin identityhttp.OriginError
	var invalid identity.InvalidInputError
	var forbidden identity.ForbiddenError
	var conflict identity.ConflictError
	switch {
	case errors.As(err, &decode), errors.As(err, &invalid), errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, oauth.ErrInvalidRequest):
		return sessionTokenFailure{status: 400, code: "invalid_request"}
	case errors.As(err, &csrf), errors.As(err, &origin), errors.As(err, &forbidden), errors.Is(err, oauth.ErrAccessDenied), errors.Is(err, oauth.ErrInvalidGrant):
		return sessionTokenFailure{status: 403, code: "denied"}
	case errors.Is(err, session.ErrUnauthenticated), errors.Is(err, oauth.ErrLoginRequired):
		return sessionTokenFailure{status: 401, code: "unauthenticated"}
	case errors.As(err, &conflict):
		return sessionTokenFailure{status: 409, code: "conflict"}
	default:
		return sessionTokenFailure{status: 503, code: "unavailable"}
	}
}

func sessionTokenWrite(w http.ResponseWriter, status int, out sessionTokenResponse) {
	body, err := json.Marshal(out)
	if err != nil || len(body) > maximumSessionTokenResponse {
		status, body = http.StatusServiceUnavailable, []byte(`{"error":"unavailable"}`)
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

type sessionTokenAttemptKey struct{}
type sessionTokenAttempt struct {
	proof      capability.Proof
	completion *sessionTokenCompletion
}
type sessionTokenHandler struct{ pipeline http.Handler }

func (h *sessionTokenHandler) WithOperationMiddleware(m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	pipeline, err := identityhttp.WithOperationMiddleware(h.pipeline, m)
	if err != nil {
		return nil, err
	}
	return &sessionTokenHandler{pipeline: pipeline}, nil
}

func (h *sessionTokenHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	attempt := &sessionTokenAttempt{}
	if r != nil {
		r = r.WithContext(context.WithValue(r.Context(), sessionTokenAttemptKey{}, attempt))
	}
	defer func() {
		// Discard local custody even after cancellation, without retries or IO.
		_ = attempt.proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	}()
	protect := func() {
		for name := range w.Header() {
			if strings.EqualFold(name, "Set-Cookie") || strings.EqualFold(name, "Location") || strings.EqualFold(name, "Authorization") ||
				strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "Trailer") || strings.HasPrefix(strings.ToLower(name), strings.ToLower(http.TrailerPrefix)) {
				delete(w.Header(), name)
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	protect()
	writer := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(status int) { protect(); next(status) }
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(body []byte) (int, error) { protect(); return next(body) }
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
			return func() { protect(); next() }
		},
		FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
			return func() error { protect(); return next() }
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(reader io.Reader) (int64, error) { protect(); return next(reader) }
		},
	})
	h.pipeline.ServeHTTP(writer, r)
	protect()
}

func sessionTokenOperationWire(c SessionTokenFeatureConfig, cookie string) *identityhttp.WireOperation {
	return privateSessionOperationWire(c.Origin, cookie, false)
}

func privateSessionOperationWire(origin identityhttp.Origin, cookie string, preparing bool) *identityhttp.WireOperation {
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	text := func(maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	id := map[string]any{"type": "string", "minLength": 22, "maxLength": 22, "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	completion := func(outcome any, replayed any) map[string]any {
		return object([]string{"outcome", "command_id", "replayed"}, map[string]any{"outcome": outcome, "command_id": id, "replayed": replayed})
	}
	first := object([]string{"completion", "access_token", "token_type", "expires_at", "scopes"}, map[string]any{
		"completion":   completion(map[string]any{"const": "committed"}, map[string]any{"const": false}),
		"access_token": map[string]any{"type": "string", "minLength": 1, "maxLength": 16384, "readOnly": true},
		"token_type":   map[string]any{"const": "Bearer"}, "expires_at": map[string]any{"type": "string", "format": "date-time"},
		"scopes": map[string]any{"type": "array", "minItems": 1, "maxItems": 16, "uniqueItems": true, "items": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[\\x21\\x23-\\x5b\\x5d-\\x7e]+$"}},
	})
	proof := map[string]any{"type": "string", "minLength": 1, "maxLength": maximumPrivateSessionProof,
		"pattern":   "^cap1\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$",
		"writeOnly": true, "description": "Canonical bounded capability syntax only; signature, purpose, current validity and consumption remain native authority."}
	request := object([]string{"proof", "proof_command_id", "grant_id"}, map[string]any{
		"proof": proof, "proof_command_id": id, "grant_id": id,
	})
	operation, cookieScheme := sessionTokenOperation, "PrivateSessionTokenCookie"
	description := "Opt-in private session JWT exchange only. Exact POST path and HTTPS tenant origin; no query, escaped path, bearer-header fallback or body selectors. Cookie/CSRF/original Idempotency-Key are required. Current session subject supplies shared keyed rate.secret admission; native execution rechecks current browser, transactional CSRF, consent and original one-use proof. Only the first error-free acknowledged commit reveals a JWT once. Committed retry returns completion only; unknown returns 503 with bounded original command metadata when known. No automatic retry, regeneration, recovery-secret delivery or standard token/discovery change."
	if preparing {
		operation, cookieScheme = sessionTokenPrepareOperation, "PrivateSessionTokenPrepareCookie"
		description = "Opt-in private session proof preparation only. Exact tenant HTTPS, original cookie, stored synchronizer and Idempotency-Key are required. The body is an empty object; the native owner selects client, resource, audience and scopes. A first acknowledged commit delivers one short-lived proof and its original custody IDs, not a JWT. A committed retry returns only completion; an unknown outcome returns 503 without proof. Standard OAuth and discovery are unchanged."
		request = object([]string{}, map[string]any{})
		first = object([]string{"completion", "proof", "proof_command_id", "grant_id", "expires_at"}, map[string]any{
			"completion":       completion(map[string]any{"const": "committed"}, map[string]any{"const": false}),
			"proof":            map[string]any{"type": "string", "minLength": 1, "maxLength": maximumPrivateSessionProof, "pattern": proof["pattern"], "readOnly": true},
			"proof_command_id": id, "grant_id": id, "expires_at": map[string]any{"type": "string", "format": "date-time"},
		})
	}
	historical := object([]string{"completion"}, map[string]any{"completion": completion(map[string]any{"const": "committed"}, map[string]any{"const": true})})
	failure := object([]string{"error"}, map[string]any{
		"error":      map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "unauthenticated", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "conflict", "in_progress", "unavailable"}},
		"completion": completion(map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}}, map[string]any{"type": "boolean"}),
	})
	response := func(schema any) map[string]any {
		return map[string]any{"description": "No-store/nosniff JSON, Pragma: no-cache and Referrer-Policy: no-referrer. No cookies or raw native errors.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(map[string]any{"oneOf": []any{first, historical}})}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	// Shared router origin admission can reject before the feature JSON handler.
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["408"] = map[string]any{"description": "Cancellation during shared origin admission; no token delivery.", "content": map[string]any{"text/plain": map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": operation,
		"description": description,
		"security":    []any{map[string]any{cookieScheme: []string{}}},
		"parameters": []any{
			map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "const": string(origin)}},
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$", "writeOnly": true}},
			map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": text(256)},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": request}}}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Exactly the selected secure HttpOnly host-only ordinary session cookie. No Authorization or Proxy-Authorization header or alternative transport."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: cookieScheme, Definition: scheme}}}
}
