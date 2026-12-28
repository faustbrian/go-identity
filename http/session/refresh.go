package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const refreshOperation = "identity.session.refresh"
const refreshPath = "/v1/session/refresh"

// RefreshConfig selects cookie-only refresh with the exact primary reader,
// an owned native executor and matching session/CSRF issuance configuration.
// Ordinary projections and guest/alternate credential flows never participate.
type RefreshConfig struct {
	GetConfig
	Executor       session.RotationExecutor
	Rotation       session.RotationConfig
	CSRFKey        session.CSRFKey
	CSRFKeys       []session.CSRFKey
	CSRFCookie     session.CSRFCookiePolicy
	TrustedOrigins []identityhttp.Origin
}

type refreshAttempt struct {
	cookies  []string
	delivery readDelivery
	out      RefreshResponse
}

type refreshAttemptKey struct{}

type refreshState struct {
	read    GetState
	csrf    session.CSRFToken
	version uint64
	attempt *refreshAttempt
}

// RefreshResponse contains only the safe current version and outcome. A
// committed result need not have delivered cookies; recover unknown outcomes
// using the original command under the native owner's result-access policy.
type RefreshResponse struct {
	Version       uint64             `json:"version,omitempty"`
	CommandID     identity.CommandID `json:"commandID,omitempty"`
	CommitOutcome string             `json:"commitOutcome"`
	Error         string             `json:"error,omitempty"`
}

// NewRefreshHandler constructs only POST /v1/session/refresh. It takes a
// positive expectedVersion, one host-only session cookie and one origin-bound
// synchronizer header. No request key, recovery or weaker transport fallback
// is available. Only one error-free native commit may issue replacement
// cookies. Configuration is validated without performing owner I/O.
func NewRefreshHandler(c RefreshConfig) (http.Handler, error) {
	if c.Transport != session.CredentialCookie || c.ReadOnly != nil || c.CompanionCache != nil || c.AccountSet != nil || len(c.CSRFKeys) == 0 || len(c.CSRFKeys) > 4 ||
		c.CSRFKey.Version() == 0 || c.Rotation.Cookie != c.Cookie || c.Rotation.MaximumDuration > c.MaximumDuration {
		return nil, identityhttp.ErrInvalidInput
	}
	if _, err := NewGetHandler(c.GetConfig); err != nil {
		return nil, err
	}
	c.CSRFKeys = slices.Clone(c.CSRFKeys)
	versions := make(map[uint32]bool, len(c.CSRFKeys))
	for _, key := range c.CSRFKeys {
		if key.Version() == 0 || versions[key.Version()] {
			return nil, identityhttp.ErrInvalidInput
		}
		versions[key.Version()] = true
	}
	if !versions[c.CSRFKey.Version()] || !refreshCSRFKeyRetained(c.CSRFKey, c.CSRFKeys) {
		return nil, identityhttp.ErrInvalidInput
	}
	native, err := session.NewSessionRotatorWithCSRF(c.Sessions, c.Executor, c.Rotation, c.CSRFKey)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, _ := c.Cookie.DeletionAttributes()
	csrfCookie, err := c.CSRFCookie.DeletionAttributes()
	if err != nil || csrfCookie.Name == cookie.Name {
		return nil, identityhttp.ErrInvalidInput
	}
	network, _ := identityhttp.NewNetworkResolver(c.Network)
	decoder, _ := identityhttp.NewRequestDecoder(c.Network.Limits)
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	handler, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[refreshState]{
		MaximumDuration: c.MaximumDuration,
		Reject: func(w http.ResponseWriter, r *http.Request, err error) {
			out := RefreshResponse{CommitOutcome: "none", Error: "unavailable"}
			if r != nil {
				if attempt, ok := r.Context().Value(refreshAttemptKey{}).(*refreshAttempt); ok {
					attempt.cookies = nil
					if attempt.out.CommitOutcome != "" {
						out.CommandID, out.CommitOutcome = attempt.out.CommandID, attempt.out.CommitOutcome
					}
				}
			}
			status := http.StatusServiceUnavailable
			var rejected getFailure
			if errors.As(err, &rejected) {
				status, out.Error = rejected.status, rejected.code
				if rejected.allow != "" {
					w.Header().Set("Allow", rejected.allow)
				}
				if rejected.retry > 0 {
					refreshRetryAfter(w, rejected.retry)
				}
			} else if errors.Is(err, identityhttp.ErrInvalidInput) {
				status, out.Error = http.StatusBadRequest, "invalid_request"
			}
			sendRefresh(w, status, out)
		},
		Decode: func(r *http.Request) (refreshState, error) {
			state := refreshState{attempt: r.Context().Value(refreshAttemptKey{}).(*refreshAttempt)}
			if r.URL.Path != refreshPath || r.URL.EscapedPath() != refreshPath {
				return state, getFailure{status: http.StatusNotFound, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return state, getFailure{status: http.StatusMethodNotAllowed, code: "method_not_allowed", allow: http.MethodPost}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return state, identityhttp.ErrInvalidInput
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return state, identityhttp.ErrInvalidInput
			}
			if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return state, identityhttp.ErrInvalidInput
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" {
				return state, getFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
			}
			input, err := identityhttp.DecodeJSON[struct {
				ExpectedVersion uint64 `json:"expectedVersion"`
			}](decoder, r)
			if err != nil || input.ExpectedVersion == 0 {
				return state, identityhttp.ErrInvalidInput
			}
			proof, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return state, getFailure{status: http.StatusForbidden, code: "origin_or_csrf_denied"}
			}
			wire, found, err := decoder.CookieBearer(r, cookie.Name, identityhttp.HeaderOptional)
			if err != nil {
				return state, identityhttp.ErrInvalidInput
			}
			state.read.facts, state.version, state.csrf = facts, input.ExpectedVersion, proof
			if found {
				token, err := session.ParseToken(wire.Token())
				if err != nil {
					return state, identityhttp.ErrInvalidInput
				}
				state.read.credential, _ = session.NewCredential(session.CredentialCookie, token)
				state.read.present = true
			}
			return state, nil
		},
		Authenticate: func(r *http.Request, state refreshState) (refreshState, error) {
			var err error
			state.read, err = authenticateSession(c.GetConfig, r, state.read)
			return state, err
		},
		Admit: func(r *http.Request, state refreshState) error {
			admission, err := c.Rate.Admit(r.Context(), state.read.facts, refreshOperation, state.read.principal.UserID)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: admission.RetryAfter}
			}
			if err != nil || !admission.Allowed || r.Context().Err() != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, state refreshState) {
			handleRefresh(w, r, state, c, native)
		},
	})
	if err != nil {
		return nil, err
	}
	return &protectedPipeline{pipeline: handler, serve: func(next http.Handler, w http.ResponseWriter, r *http.Request) {
		attempt := &refreshAttempt{}
		if r != nil {
			r = r.WithContext(context.WithValue(r.Context(), refreshAttemptKey{}, attempt))
		}
		serveSessionCookiesChecked(next, w, r, func() []string {
			if attempt.delivery.refused || attempt.delivery.status != http.StatusOK {
				return nil
			}
			return attempt.cookies
		}, &attempt.delivery)
	}}, nil
}

func handleRefresh(w http.ResponseWriter, r *http.Request, state refreshState, c RefreshConfig, native *session.SessionRotator) {
	// An operation middleware already committed the response, so the
	// rotated cookies could never be delivered: rotating now would replace
	// the browser's session with one it never receives.
	if state.attempt.delivery.committed {
		return
	}
	out := RefreshResponse{CommitOutcome: "none"}
	send := func(status int, code string) {
		out.Error = code
		sendRefresh(w, status, out)
	}
	original := state.read.result
	if !original.Authenticated {
		send(http.StatusUnauthorized, "unauthenticated")
		return
	}
	if r.Context().Err() != nil || original.ValidateAt(c.Now()) != nil {
		send(http.StatusServiceUnavailable, "unavailable")
		return
	}
	spec, err := original.Session.Bindings()
	if err != nil {
		send(http.StatusServiceUnavailable, "unavailable")
		return
	}
	// The native rotation owner requires and compares this entire original
	// record, including its exact CSRF digest, under its session write lock.
	binding := session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}
	keyOK := false
	for _, key := range c.CSRFKeys {
		if original.Session.CSRFState().Check(binding, state.csrf, key) == nil {
			keyOK = true
			break
		}
	}
	if !keyOK {
		send(http.StatusForbidden, "origin_or_csrf_denied")
		return
	}
	if spec.Version != state.version {
		send(http.StatusConflict, "stale_version")
		return
	}
	command, err := identity.NewCommandID()
	if err != nil {
		send(http.StatusServiceUnavailable, "unavailable")
		return
	}
	prepared, err := native.Prepare(original, command, string(command))
	if err != nil {
		if errors.Is(err, session.ErrRotationDeferred) {
			send(http.StatusConflict, "refresh_deferred")
		} else {
			send(http.StatusServiceUnavailable, "unavailable")
		}
		return
	}
	result, err := native.Rotate(r.Context(), prepared)
	out.CommandID, out.CommitOutcome = result.CommandID, logoutOutcome(result.CommitOutcome)
	state.attempt.out = out
	if err != nil || result.CommitOutcome != identity.CommitOutcomeCommitted || result.CommandID != command || result.Replayed {
		sendRefreshFailure(w, send, result, err)
		return
	}
	successor, err := result.Session.Bindings()
	if err != nil {
		send(http.StatusServiceUnavailable, "unavailable")
		return
	}
	now := c.Now()
	life, lifeErr := result.Session.LifetimeAcross(now)
	cookie, cookieErr := c.CSRFCookie.Attributes(successor.Remember, now, life.AbsoluteExpiresAt)
	token, tokenErr := result.Token.Reveal()
	sync, syncErr := prepared.CSRFToken()
	wire, wireErr := sync.Reveal()
	if lifeErr != nil || cookieErr != nil || tokenErr != nil || syncErr != nil || wireErr != nil ||
		result.Transport != session.CredentialCookie || result.Cookie.Value != "" || r.Context().Err() != nil || original.ValidateAt(now) != nil {
		send(http.StatusServiceUnavailable, "unavailable")
		return
	}
	characteristic := result.Cookie
	characteristic.Value, cookie.Value = token, wire
	state.attempt.cookies = []string{characteristic.String(), cookie.String()}
	state.attempt.delivery.valid = func() bool {
		return r.Context().Err() == nil && original.ValidateAt(c.Now()) == nil
	}
	failure := out
	failure.Error = "unavailable"
	state.attempt.delivery.refusal, _ = json.Marshal(failure)
	state.attempt.delivery.refusal = append(state.attempt.delivery.refusal, '\n')
	out.Version = successor.Version
	send(http.StatusOK, "")
}

func refreshCSRFKeyRetained(selected session.CSRFKey, retained []session.CSRFKey) bool {
	// Compare opaque material through the existing domain-separated check,
	// without entropy or storage during configuration.
	probe, err := session.ParseCSRFToken("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	if err != nil {
		return false
	}
	binding := session.CSRFBinding{TenantID: "session-refresh-config", SessionID: "session-refresh-config", SessionVersion: 1}
	state, err := probe.Digest(selected, binding)
	if err != nil {
		return false
	}
	for _, key := range retained {
		if state.Check(binding, probe, key) == nil {
			return true
		}
	}
	return false
}

func sendRefreshFailure(w http.ResponseWriter, send func(int, string), r session.RotationResult, err error) {
	var denied identity.ForbiddenError
	switch {
	case errors.As(err, &denied):
		send(http.StatusForbidden, "denied")
	case r.CommitOutcome == identity.CommitOutcomeConflict:
		send(http.StatusConflict, "conflict")
	case r.CommitOutcome == identity.CommitOutcomeInProgress:
		refreshRetryAfter(w, r.RetryAfter)
		send(http.StatusConflict, "in_progress")
	default:
		send(http.StatusServiceUnavailable, "unavailable")
	}
}

func refreshRetryAfter(w http.ResponseWriter, delay time.Duration) {
	w.Header().Set("Retry-After", strconv.FormatInt(int64((delay+time.Second-1)/time.Second), 10))
}

func sendRefresh(w http.ResponseWriter, status int, out RefreshResponse) {
	body, err := json.Marshal(out)
	if err != nil {
		response(w, http.StatusServiceUnavailable, `{"commitOutcome":"none","error":"unavailable"}`)
		return
	}
	response(w, status, string(body))
}
