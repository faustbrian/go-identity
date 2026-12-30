package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// DurableLastLoginMethodOwner owns primary-cookie authentication, self policy,
// stored CSRF and durable state. Each call invokes admission synchronously once
// with the verified current self before private storage or command mapping. It
// must honor admission errors and original validity, never retain the callback,
// and support concurrent requests. Read results preserve original ValidUntil;
// command receipts convey history only, never current authentication authority.
type DurableLastLoginMethodOwner interface {
	ReadDurableLastLoginMethod(context.Context, session.LastLoginMethodReadRequest, func(context.Context, identity.UserID) error) (session.LastLoginMethodReadResult, error)
	ChangeDurableLastLoginMethod(context.Context, DurableLastLoginMethodChangeRequest, func(context.Context, identity.UserID) error) (identity.CommandResult, error)
}

// DurableLastLoginMethodChangeRequest preserves the original cookie, opaque
// synchronizer and exact request key. Kind is selected by the fixed route, not
// client input. The trusted network supplies tenant; no user or privacy override
// is accepted. Native owns command identity, scope selection and replay.
type DurableLastLoginMethodChangeRequest struct {
	Source session.GetRequest
	Proof  session.CSRFToken
	Key    identity.IdempotencyKey
	Kind   session.LastLoginMethodPreferenceKind
}

func (DurableLastLoginMethodChangeRequest) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sessionhttp.DurableLastLoginMethodChangeRequest(redacted)")
}

// MarshalJSON and MarshalText forbid implicit credential serialization.
func (DurableLastLoginMethodChangeRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (DurableLastLoginMethodChangeRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// DurableLastLoginMethodConfig explicitly selects durable self preferences,
// independently of the advisory cookie hint. Native and the shared safe Rate
// are borrowed concurrency-safe owners. Now is prompt and in Native's clock
// domain. MaximumDuration is 1ms..30s; earlier request/native deadlines win.
// TrustedOrigins must allow the exact mapped tenant HTTPS origin for changes.
type DurableLastLoginMethodConfig struct {
	Network            identityhttp.NetworkConfig
	OriginalCookieName string
	TrustedOrigins     []identityhttp.Origin
	Native             DurableLastLoginMethodOwner
	Rate               *identityhttp.SafeRateLimiter
	Now                func() time.Time
	MaximumDuration    time.Duration
}

type durableMethodRoute struct {
	id, path, method string
	kind             session.LastLoginMethodPreferenceKind
}

// NewDurableLastLoginMethodFeature constructs four opt-in original-cookie
// operations without IO. GET reads consent and display state, optionally
// comparing exactly one method candidate. Three keyed POST operations accept
// only JSON {} and require exact Origin plus current stored-session CSRF.
// No operation emits cookies, CSRF, session metadata or authentication proof.
// Combine its Operations with other identity/session selections under one ID.
func NewDurableLastLoginMethodFeature(c DurableLastLoginMethodConfig) (identityhttp.Feature, error) {
	name := c.OriginalCookieName
	if adminStatusMissing(c.Native) || !c.Rate.Configured() || c.Now == nil ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		len(name) <= len("__Host-") || len(name) > 128 || !strings.HasPrefix(name, "__Host-") ||
		name == accountSetBrowserCookieName || strings.HasPrefix(name, "__Host-identity-account-slot-") ||
		name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" ||
		(&http.Cookie{Name: name, Value: "x", Path: "/", Secure: true}).Valid() != nil {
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
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	routes := []durableMethodRoute{{id: string(session.LastLoginMethodReadAction), path: "/v1/session/last-method-durable-read", method: http.MethodGet}}
	for _, kind := range []session.LastLoginMethodPreferenceKind{session.LastLoginMethodOptIn, session.LastLoginMethodClear, session.LastLoginMethodWithdraw} {
		op, _ := kind.Operation()
		routes = append(routes, durableMethodRoute{id: op.OperationID, path: "/v1/session/" + strings.TrimPrefix(op.OperationID, "identity.session."), method: http.MethodPost, kind: kind})
	}
	operations := make([]identityhttp.OperationDescriptor, 0, len(routes))
	for _, route := range routes {
		h := durableMethodHandler{route: route, network: network, decoder: decoder, origins: origins, csrf: csrf, cookie: name, native: c.Native, rate: c.Rate, now: c.Now, duration: c.MaximumDuration}
		policy := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
		if route.method == http.MethodPost {
			policy = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: route.id, Handler: h, CSRF: policy, MaximumSerializedBytes: 1024})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = durableLastMethodWire(route, name)
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/session", Operations: operations})
}

type durableMethodHandler struct {
	route    durableMethodRoute
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	origins  *identityhttp.OriginGuard
	csrf     *identityhttp.CSRFDecoder
	cookie   string
	native   DurableLastLoginMethodOwner
	rate     *identityhttp.SafeRateLimiter
	now      func() time.Time
	duration time.Duration
}

type durableMethodInput struct {
	change DurableLastLoginMethodChangeRequest
	facts  identityhttp.NetworkFacts
	method session.LoginMethodID
	check  bool
}

type durableMethodResponse struct {
	Consented     *bool                 `json:"consented,omitempty"`
	Observed      *bool                 `json:"observed,omitempty"`
	Method        session.LoginMethodID `json:"method,omitempty"`
	Matches       *bool                 `json:"matches,omitempty"`
	CommandID     string                `json:"commandID,omitempty"`
	CommitOutcome string                `json:"commitOutcome,omitempty"`
	Error         string                `json:"error,omitempty"`
}

func (h durableMethodHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	delivery := &readDelivery{protectSynchronizer: true}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil && !delivery.committed {
				rejectDurableMethod(w, identityhttp.ErrUnavailable)
			}
		}()
		h.serve(w, r, delivery)
	})
	serveSessionCookiesChecked(inner, w, r, func() []string { return nil }, delivery)
}

func (h durableMethodHandler) serve(w http.ResponseWriter, r *http.Request, delivery *readDelivery) {
	if r == nil || r.URL == nil {
		rejectDurableMethod(w, identityhttp.ErrInvalidInput)
		return
	}
	if r.URL.Path != h.route.path || r.URL.EscapedPath() != h.route.path {
		writeDurableMethod(w, 404, durableMethodResponse{Error: "not_found"})
		return
	}
	if r.Method != h.route.method {
		w.Header().Set("Allow", h.route.method)
		writeDurableMethod(w, 405, durableMethodResponse{Error: "method_not_allowed"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, err := h.decode(r.WithContext(ctx), r)
	if err != nil {
		rejectDurableMethod(w, err)
		return
	}
	outerDeadline, _ := ctx.Deadline()
	var attempted, finished bool
	var actor identity.UserID
	var admissionErr error
	var admittedUntil time.Time
	admit := func(bounded context.Context, user identity.UserID) error {
		if attempted || finished || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || !adminSessionListID(string(user)) {
			attempted, admissionErr = true, identityhttp.ErrUnavailable
			return admissionErr
		}
		attempted, actor = true, user
		until, ok := bounded.Deadline()
		if !ok || until.After(outerDeadline) {
			admissionErr = identityhttp.ErrUnavailable
			return admissionErr
		}
		admittedUntil = until
		result, err := h.rate.Admit(bounded, input.facts, h.route.id, user)
		if errors.Is(err, identityhttp.ErrRateLimited) && result.RetryAfter > 0 {
			admissionErr = getFailure{status: 429, code: "rate_limited", retry: result.RetryAfter}
		} else if err != nil || !result.Allowed {
			admissionErr = identityhttp.ErrUnavailable
		}
		return admissionErr
	}
	var read session.LastLoginMethodReadResult
	var command identity.CommandResult
	if h.route.kind == 0 {
		read, err = h.native.ReadDurableLastLoginMethod(ctx, session.LastLoginMethodReadRequest{TenantID: input.change.Source.TenantID, Credential: input.change.Source.Credential, CorrelationID: h.route.id}, admit)
	} else {
		command, err = h.native.ChangeDurableLastLoginMethod(ctx, input.change, admit)
	}
	finished = true
	if ctx.Err() != nil {
		rejectDurableMethod(w, ctx.Err())
		return
	}
	if admissionErr != nil {
		rejectDurableMethod(w, admissionErr)
		return
	}
	if err != nil && (h.route.kind == 0 || command.Binding.CommandID == "") {
		rejectDurableMethod(w, err)
		return
	}
	if !attempted || actor == "" || admittedUntil.IsZero() || !time.Now().Before(admittedUntil) {
		rejectDurableMethod(w, identityhttp.ErrUnavailable)
		return
	}
	// Owner callbacks are canceled when their native call returns. Retain only
	// their unchanged exclusive deadline, not that already-released context.
	delivery.valid = func() bool { return ctx.Err() == nil && time.Now().Before(admittedUntil) }
	if h.route.kind != 0 {
		h.writeCommand(w, input.change, actor, command, err)
		return
	}
	method := string(read.Resolution.Method)
	if !adminSessionListInstant(read.ValidUntil) || read.Resolution.Observed && (!read.Consented || method == "") || method != "" && !durableMethodID(method) {
		rejectDurableMethod(w, identityhttp.ErrUnavailable)
		return
	}
	delivery.valid = func() bool {
		now := h.now()
		return ctx.Err() == nil && time.Now().Before(admittedUntil) && !now.IsZero() && now.Before(read.ValidUntil)
	}
	if !delivery.current() {
		rejectDurableMethod(w, identityhttp.ErrUnavailable)
		return
	}
	out := durableMethodResponse{Consented: &read.Consented, Observed: &read.Resolution.Observed, Method: read.Resolution.Method}
	if input.check {
		matches := read.Resolution.Matches(input.method)
		out.Matches = &matches
	}
	writeDurableMethod(w, 200, out)
}

func (h durableMethodHandler) decode(r, original *http.Request) (s durableMethodInput, err error) {
	if r.URL.ForceQuery || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	read := h.route.kind == 0
	for name := range r.Header {
		switch durableMethodChannel(name) {
		case "trailer", "authorization", "proxyauthorization", "xapikey", "xidempotencykey":
			return s, identityhttp.ErrInvalidInput
		case "idempotencykey":
			if read || !strings.EqualFold(name, "Idempotency-Key") {
				return s, identityhttp.ErrInvalidInput
			}
		case "csrftoken", "xcsrftoken":
			if read || !strings.EqualFold(name, "X-CSRF-Token") {
				return s, identityhttp.ErrInvalidInput
			}
		}
	}
	requirement := identityhttp.HeaderRequired
	if read {
		requirement = identityhttp.HeaderForbidden
	}
	s.change.Key, _, err = h.decoder.IdempotencyKey(r, requirement)
	if err != nil {
		return s, err
	}
	durableMethodQueryStep()
	query, err := h.decoder.Query(r)
	if err != nil {
		return s, err
	}
	if read {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.ProtoMajor != 2 && r.Body != nil && r.Body != http.NoBody {
			return s, identityhttp.ErrInvalidInput
		}
		for name, values := range query {
			if name != "method" || len(values) != 1 || !durableMethodID(values[0]) {
				return s, identityhttp.ErrInvalidInput
			}
			s.method, s.check = session.LoginMethodID(values[0]), true
		}
	} else if r.URL.RawQuery != "" {
		return s, identityhttp.ErrInvalidInput
	}
	s.facts, err = h.network.Resolve(r)
	if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Scheme() != "https" || s.facts.TenantID() == "" {
		return s, getFailure{status: 421, code: "misdirected_request"}
	}
	if !read {
		if _, err = h.origins.CheckBound(r, identityhttp.Origin(s.facts.Origin())); err != nil {
			return s, getFailure{status: 403, code: "origin_denied"}
		}
	}
	wire, found, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderOptional)
	if err != nil {
		return s, err
	}
	if !found {
		return s, session.ErrUnauthenticated
	}
	for _, cookie := range r.Cookies() {
		name := durableMethodChannel(cookie.Name)
		if name == "idempotencykey" || name == "xidempotencykey" || name == "csrftoken" || name == "xcsrftoken" ||
			name == durableMethodChannel(h.cookie) && cookie.Name != h.cookie {
			return s, identityhttp.ErrInvalidInput
		}
	}
	token, err := session.ParseToken(wire.Token())
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.change.Source = session.GetRequest{TenantID: s.facts.TenantID(), Credential: credential}
	s.change.Kind = h.route.kind
	if read {
		return s, nil
	}
	if _, err = identityhttp.DecodeJSON[struct{}](h.decoder, r); err != nil || len(original.Trailer) != 0 || len(r.Trailer) != 0 {
		if r.Context().Err() != nil {
			return s, r.Context().Err()
		}
		return s, identityhttp.ErrInvalidInput
	}
	durableMethodBodyStep()
	s.change.Proof, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		if r.Context().Err() != nil {
			return s, r.Context().Err()
		}
		return s, session.ErrCSRFDenied
	}
	return s, nil
}

// durableMethodQueryStep runs just after the retry key is read and before the
// query is decoded. It does nothing in production; tests replace it to end
// the request inside that window.
var durableMethodQueryStep = func() {}

// durableMethodBodyStep runs just after a change decodes its body and before
// its synchronizer is read. It does nothing in production; tests replace it
// to end the request inside that window.
var durableMethodBodyStep = func() {}

func durableMethodChannel(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(name), "-", ""), "_", "")
}

func durableMethodID(method string) bool {
	if len(method) < 1 || len(method) > 64 {
		return false
	}
	for i := range len(method) {
		b := method[i]
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || i > 0 && strings.ContainsRune("._:-", rune(b))) {
			return false
		}
	}
	return true
}

func (h durableMethodHandler) writeCommand(w http.ResponseWriter, input DurableLastLoginMethodChangeRequest, actor identity.UserID, result identity.CommandResult, err error) {
	op, _ := input.Kind.Operation()
	b := result.Binding
	if result.Validate() != nil || b.ValidateFor(op) != nil || b.TenantID != input.Source.TenantID || b.UserID != actor || b.ActorID != identity.ActorID(actor) || b.ActorKind != authorization.SubjectUser || result.Feature == nil || result.Feature.Operation != op {
		// The owner ran and may have committed, so a result the transport
		// cannot back is unknown, and its unbound command is not echoed.
		writeDurableMethod(w, http.StatusServiceUnavailable, durableMethodResponse{CommitOutcome: "unknown", Error: "unavailable"})
		return
	}
	out := durableMethodResponse{CommandID: string(b.CommandID)}
	status := 503
	switch result.Outcome {
	case identity.CommitOutcomeCommitted:
		out.CommitOutcome = "committed"
		status = 200
		if err != nil {
			status = 503
			out.Error = "unavailable"
		}
	case identity.CommitOutcomeConflict:
		out.CommitOutcome = "conflict"
		out.Error = "conflict"
		status = 409
	case identity.CommitOutcomeInProgress:
		out.CommitOutcome = "in_progress"
		out.Error = "in_progress"
		status = 409
		refreshRetryAfter(w, result.RetryAfter)
	case identity.CommitOutcomeNotCommitted:
		out.CommitOutcome = "not_committed"
		out.Error = "unavailable"
	case identity.CommitOutcomeUnknown:
		out.CommitOutcome = "unknown"
		out.Error = "unavailable"
	default:
		rejectDurableMethod(w, identityhttp.ErrUnavailable)
		return
	}
	writeDurableMethod(w, status, out)
}

func rejectDurableMethod(w http.ResponseWriter, err error) {
	status, code := selfSessionListError(err)
	var failure getFailure
	var conflict identity.ConflictError
	if errors.As(err, &failure) {
		status, code = failure.status, failure.code
		if failure.retry > 0 {
			refreshRetryAfter(w, failure.retry)
		}
	} else if errors.As(err, &conflict) {
		status, code = http.StatusConflict, "conflict"
	}
	writeDurableMethod(w, status, durableMethodResponse{Error: code})
}

func writeDurableMethod(w http.ResponseWriter, status int, out durableMethodResponse) {
	body, err := json.Marshal(out)
	if err != nil {
		response(w, 503, `{"error":"unavailable"}`)
		return
	}
	response(w, status, string(body))
}
