package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/felixge/httpsnoop"
)

const (
	bearerIssueOperation    = "identity.session.bearer-issue"
	bearerIssuePath         = "/v1/session/bearer-issue"
	bearerIssueTokenHeader  = "X-Identity-Session-Bearer"
	bearerIssueExpiryHeader = "X-Identity-Session-Bearer-Expires-At"
)

// BearerIssueRateLimiter borrows the shared native secret IP budget. Admission
// precedes continuation verification; it grants no subject, command or issue
// authority. The native issuer separately owns verified command/subject rate.
type BearerIssueRateLimiter interface {
	Configured() bool
	AdmitSessionBearerIssueIP(context.Context, identityhttp.NetworkFacts) (identityhttp.AuthRateResult, error)
}

// BearerIssueConfig selects one fixed HTTPS Origin and response transport.
// Rate must be the shared native owner, not a per-request limiter. Issue must
// adapt a real native issuer: it verifies all continuation bindings against the
// exact trusted network facts, atomically reserves/applies/finalizes the original
// command, and returns bearer custody only on a newly acknowledged commit.
// Denial, expiry, replay and unknown outcomes return no bearer. No default issuer
// exists. Dependencies are borrowed, concurrency-safe and context-bounded; they
// must outlive requests. Now is a trusted prompt clock for delivery expiry only.
// MaximumDuration is 1ms..30s; earlier request deadlines win.
type BearerIssueConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Transport       session.BearerTransport
	Rate            BearerIssueRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
	Issue           func(context.Context, identityhttp.NetworkFacts, session.BearerIssueRequest) (session.BearerIssueResult, error)
}

type bearerIssueIngress struct {
	facts    identityhttp.NetworkFacts
	request  session.BearerIssueRequest
	delivery *bearerIssueDelivery
}

type bearerIssueDeliveryKey struct{}
type bearerIssueDelivery struct {
	check readDelivery
	// Retain already-revealed response bytes behind a closure, like the
	// session owner's secret custody, not printable diagnostic struct fields.
	headers func() (string, string)
}

// NewBearerIssueOperation constructs only POST /v1/session/bearer-issue without
// registering routes or performing IO. It accepts exactly one bounded JSON
// continuation and the configured exact Origin, ignores ambient cookies, and
// rejects Authorization, request keys, query/trailer and transport overrides.
// The native owner alone authenticates and consumes the continuation after IP
// admission. Success reveals original custody once in the configured JSON or
// exact response-header shape; all other outcomes disclose no credential.
// Every response is no-store; middleware cannot emit cookies or bearer headers.
// Root router composition owns CORS, including exposing the two bearer headers
// only for the selected response-header profile. This transport is not an issuer,
// native command implementation, reference mount or complete M38 qualification.
func NewBearerIssueOperation(c BearerIssueConfig) (identityhttp.OperationDescriptor, error) {
	if c.Issue == nil || adminStatusMissing(c.Rate) || !c.Rate.Configured() || c.Now == nil ||
		(c.Transport != session.BearerTransportBody && c.Transport != session.BearerTransportResponseHeader) {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[bearerIssueIngress]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (bearerIssueIngress, error) {
			return decodeBearerIssue(r, c.Origin, network, decoder, origins)
		},
		Authenticate: func(_ *http.Request, in bearerIssueIngress) (bearerIssueIngress, error) {
			// Possession parsing is not authentication. The native owner verifies
			// the continuation only after the trusted IP budget has admitted it.
			return in, nil
		},
		Admit: func(r *http.Request, in bearerIssueIngress) error {
			out, err := c.Rate.AdmitSessionBearerIssueIP(r.Context(), in.facts)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: out.RetryAfter}
			}
			if err != nil || !out.Allowed || r.Context().Err() != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Reject: func(w http.ResponseWriter, _ *http.Request, err error) { rejectBearerIssue(w, err) },
		Handle: func(w http.ResponseWriter, r *http.Request, in bearerIssueIngress) {
			handleBearerIssue(w, r.Context(), c, in)
		},
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	handler := &protectedPipeline{pipeline: pipeline, serve: serveBearerIssueResponse}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: bearerIssueOperation,
		Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFBoundOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 1024})
	if err == nil {
		op.Wire = bearerIssueWire(c.Transport)
	}
	return op, err
}

func decodeBearerIssue(r *http.Request, origin identityhttp.Origin, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, origins *identityhttp.OriginGuard) (bearerIssueIngress, error) {
	var zero bearerIssueIngress
	if r.URL.Path != bearerIssuePath || r.URL.EscapedPath() != bearerIssuePath {
		return zero, getFailure{status: 404, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return zero, getFailure{status: 405, code: "method_not_allowed", allow: http.MethodPost}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	for name := range r.Header {
		if strings.EqualFold(name, bearerIssueTokenHeader) || strings.EqualFold(name, bearerIssueExpiryHeader) ||
			strings.EqualFold(name, "X-Identity-Session-Bearer-Transport") || strings.EqualFold(name, "X-Session-Transport") || strings.EqualFold(name, "X-CSRF-Token") {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	facts, err := network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" {
		return zero, getFailure{status: 421, code: "misdirected_request"}
	}
	bound, err := origins.CheckBound(r, origin)
	if err != nil {
		return zero, getFailure{status: 403, code: "origin_denied"}
	}
	// An exact map key avoids encoding/json's case-insensitive struct matching;
	// the shared decoder still owns duplicate, UTF-8, framing and size limits.
	body, err := identityhttp.DecodeJSON[map[string]string](decoder, r)
	if err != nil || len(body) != 1 || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	continuation, err := session.ParseBearerContinuation(body["continuation"])
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	request := session.BearerIssueRequest{Continuation: continuation, Origin: string(bound)}
	delivery, ok := r.Context().Value(bearerIssueDeliveryKey{}).(*bearerIssueDelivery)
	if !ok {
		return zero, identityhttp.ErrUnavailable
	}
	return bearerIssueIngress{facts: facts, request: request, delivery: delivery}, nil
}

func handleBearerIssue(w http.ResponseWriter, ctx context.Context, c BearerIssueConfig, in bearerIssueIngress) {
	out, err := c.Issue(ctx, in.facts, in.request)
	if err != nil {
		rejectBearerIssue(w, err)
		return
	}
	now := c.Now()
	// The expiry is delivered in UTC, so its UTC year must stay within 0 through
	// 9999: a value inside that range only in its own zone would format as an
	// invalid RFC 3339 header or fail to encode.
	expires := out.ExpiresAt.UTC()
	if ctx.Err() != nil || now.IsZero() || !out.NoStore || out.Transport != c.Transport || !now.Before(out.ExpiresAt) || expires.Year() < 0 || expires.Year() > 9999 {
		rejectBearerIssue(w, identityhttp.ErrUnavailable)
		return
	}
	credential, err := out.Bearer.Reveal()
	if err != nil {
		rejectBearerIssue(w, identityhttp.ErrUnavailable)
		return
	}
	in.delivery.check.valid = func() bool {
		now := c.Now()
		return ctx.Err() == nil && !now.IsZero() && now.Before(out.ExpiresAt)
	}
	if c.Transport == session.BearerTransportResponseHeader {
		expiry := out.ExpiresAt.UTC().Format(time.RFC3339Nano)
		in.delivery.headers = func() (string, string) { return credential, expiry }
		w.WriteHeader(http.StatusOK)
		return
	}
	body, err := json.Marshal(struct {
		TokenType   string    `json:"token_type"`
		AccessToken string    `json:"access_token"`
		ExpiresAt   time.Time `json:"expires_at"`
	}{"Bearer", credential, out.ExpiresAt.UTC()})
	defer clear(body)
	if err != nil {
		rejectBearerIssue(w, identityhttp.ErrUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func rejectBearerIssue(w http.ResponseWriter, err error) {
	failure := getFailure{status: 503, code: "unavailable"}
	var specific getFailure
	var forbidden identity.ForbiddenError
	var conflict identity.ConflictError
	var unknown identity.UnknownCommitError
	switch {
	case errors.As(err, &specific):
		failure = specific
	case errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, session.ErrInvalidInput):
		failure = getFailure{status: 400, code: "invalid_request"}
	case errors.As(err, &forbidden), errors.Is(err, session.ErrUnauthenticated):
		failure = getFailure{status: 403, code: "issuance_denied"}
	case errors.As(err, &conflict):
		failure = getFailure{status: 409, code: "issuance_denied"}
	case errors.As(err, &unknown):
		failure.code = "outcome_unknown"
	}
	if failure.allow != "" {
		w.Header().Set("Allow", failure.allow)
	}
	if failure.retry > 0 {
		refreshRetryAfter(w, failure.retry)
	}
	response(w, failure.status, `{"error":"`+failure.code+`"}`)
}

func serveBearerIssueResponse(pipeline http.Handler, w http.ResponseWriter, r *http.Request) {
	delivery := &bearerIssueDelivery{}
	if r != nil {
		r = r.WithContext(context.WithValue(r.Context(), bearerIssueDeliveryKey{}, delivery))
	}
	protect := func() {
		for name := range w.Header() {
			if strings.EqualFold(name, bearerIssueTokenHeader) || strings.EqualFold(name, bearerIssueExpiryHeader) ||
				strings.EqualFold(name, "Trailer") || strings.HasPrefix(strings.ToLower(name), strings.ToLower(http.TrailerPrefix)) {
				delete(w.Header(), name)
			}
		}
		if delivery.check.committed && !delivery.check.refused && delivery.check.status == http.StatusOK && delivery.headers != nil {
			bearer, expires := delivery.headers()
			w.Header().Set(bearerIssueTokenHeader, bearer)
			w.Header().Set(bearerIssueExpiryHeader, expires)
		}
	}
	guard := httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(status int) { protect(); next(status) }
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(body []byte) (int, error) { protect(); return next(body) }
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc { return func() { protect(); next() } }, FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
			return func() error { protect(); return next() }
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(body io.Reader) (int64, error) { protect(); return next(body) }
		},
	})
	protect()
	defer func() { protect(); delivery.headers = nil }()
	// The shared response owner retains no-store, exact cookie isolation and
	// delivery-time cancellation/expiry checks through every commitment path.
	serveSessionCookiesChecked(pipeline, guard, r, func() []string { return nil }, &delivery.check)
}
