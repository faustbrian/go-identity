package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const cookieLabelUpdateOperation = "identity.session.update"
const cookieLabelUpdatePath = "/v1/session/update"

// CookieLabelUpdateOwner authenticates the original, checks its stored proof,
// and calls the synchronous verified-subject quota once before command work.
// It must honor callback errors and original admission bounds, and never retain
// the callback. Borrowed dependencies support concurrent requests.
type CookieLabelUpdateOwner interface {
	UpdateCookieLabel(context.Context, CookieLabelUpdateRequest, func(context.Context, identity.UserID) error) (session.CookieUpdateResult, error)
}

// CookieLabelUpdateRequest carries the original wire custody and bounded
// label-only input. The trusted network supplies tenant; there is no user,
// time, or security-state override.
type CookieLabelUpdateRequest struct {
	TenantID        identity.TenantID
	Credential      session.Credential
	Proof           session.CSRFToken
	IdempotencyKey  identity.IdempotencyKey
	SessionID       string
	ExpectedVersion uint64
	DeviceLabel     string
}

// Format withholds all request fields, including credential custody.
func (CookieLabelUpdateRequest) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sessionhttp.CookieLabelUpdateRequest(redacted)")
}

// MarshalJSON and MarshalText reject accidental credential serialization.
func (CookieLabelUpdateRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (CookieLabelUpdateRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// CookieLabelUpdateConfig selects one ordinary original cookie and the shared
// safe limiter. The exact effective tenant HTTPS origin must also be allowed.
// Now must be prompt and in the native owner's time domain. Duration is
// 1ms..30s; earlier request and native admission deadlines win.
type CookieLabelUpdateConfig struct {
	Network            identityhttp.NetworkConfig
	OriginalCookieName string
	TrustedOrigins     []identityhttp.Origin
	Native             CookieLabelUpdateOwner
	Rate               *identityhttp.SafeRateLimiter
	Now                func() time.Time
	MaximumDuration    time.Duration
}

// NewCookieLabelUpdateOperation constructs the opt-in keyed browser POST.
// It never changes or renews the original cookie; only a newly acknowledged
// exact commit can return a replacement synchronizer in X-CSRF-Token.
func NewCookieLabelUpdateOperation(c CookieLabelUpdateConfig) (identityhttp.OperationDescriptor, error) {
	name := c.OriginalCookieName
	if adminStatusMissing(c.Native) || c.Rate == nil || !c.Rate.Configured() || c.Now == nil ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		len(name) <= len("__Host-") || len(name) > 128 || !strings.HasPrefix(name, "__Host-") ||
		name == accountSetBrowserCookieName || strings.HasPrefix(name, "__Host-identity-account-slot-") ||
		name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" ||
		(&http.Cookie{Name: name, Value: "x", Path: "/", Secure: true}).Valid() != nil {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	guard, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{
		Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: guard, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h := cookieLabelHandler{network: network, guard: guard, decoder: decoder, csrf: csrf, name: name,
		native: c.Native, rate: c.Rate, now: c.Now, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: cookieLabelUpdateOperation, Handler: h,
		MaximumSerializedBytes: 4096, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
	})
	if err == nil {
		op.Wire = cookieLabelUpdateWire(name)
	}
	return op, err
}

type cookieLabelHandler struct {
	network  *identityhttp.NetworkResolver
	guard    *identityhttp.OriginGuard
	decoder  *identityhttp.RequestDecoder
	csrf     *identityhttp.CSRFDecoder
	name     string
	native   CookieLabelUpdateOwner
	rate     *identityhttp.SafeRateLimiter
	now      func() time.Time
	duration time.Duration
}

type cookieLabelResponse struct {
	CommandID     string                  `json:"commandID,omitempty"`
	CommitOutcome string                  `json:"commitOutcome,omitempty"`
	Session       *cookieLabelSession     `json:"session,omitempty"`
	Device        *adminSessionListDevice `json:"device,omitempty"`
	Error         string                  `json:"error,omitempty"`
}

type cookieLabelSession struct {
	ID      string `json:"id"`
	Version uint64 `json:"version"`
}

func (h cookieLabelHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	delivery := &readDelivery{protectSynchronizer: true}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil && !delivery.committed {
				writeCookieLabel(w, 503, cookieLabelResponse{Error: "unavailable"})
			}
		}()
		h.serve(w, r, delivery)
	})
	serveSessionCookiesChecked(inner, w, r, func() []string { return nil }, delivery)
}

func (h cookieLabelHandler) serve(w http.ResponseWriter, r *http.Request, delivery *readDelivery) {
	if r == nil || r.URL == nil {
		writeCookieLabel(w, 400, cookieLabelResponse{Error: "invalid_request"})
		return
	}
	if r.URL.Path != cookieLabelUpdatePath || r.URL.EscapedPath() != cookieLabelUpdatePath {
		writeCookieLabel(w, 404, cookieLabelResponse{Error: "not_found"})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeCookieLabel(w, 405, cookieLabelResponse{Error: "method_not_allowed"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decode(ctx, r)
	if err != nil {
		rejectCookieLabel(w, err)
		return
	}
	var attempted bool
	var actor identity.UserID
	var denied error
	outerDeadline, _ := ctx.Deadline()
	result, err := h.native.UpdateCookieLabel(ctx, input, func(bounded context.Context, user identity.UserID) error {
		if attempted || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || !accountSetSessionLocator(string(user)) {
			denied = identityhttp.ErrUnavailable
			return denied
		}
		attempted, actor = true, user
		if until, ok := bounded.Deadline(); !ok || until.After(outerDeadline) {
			denied = identityhttp.ErrUnavailable
			return denied
		}
		admission, err := h.rate.Admit(bounded, facts, cookieLabelUpdateOperation, user)
		if errors.Is(err, identityhttp.ErrRateLimited) && admission.RetryAfter > 0 {
			denied = getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: admission.RetryAfter}
		} else if err != nil || !admission.Allowed {
			denied = identityhttp.ErrUnavailable
		}
		return denied
	})
	if ctx.Err() != nil {
		// A cancellation after the owner returned does not undo its commit:
		// a bound committed result keeps its outcome, without delivery.
		if denied == nil && err == nil && attempted && result.CommitOutcome == identity.CommitOutcomeCommitted && cookieLabelResultScope(result, input, actor) {
			h.writeResult(w, ctx, input, result, ctx.Err(), delivery)
			return
		}
		rejectCookieLabel(w, ctx.Err())
		return
	}
	if denied != nil {
		rejectCookieLabel(w, denied)
		return
	}
	if err != nil && result.CommandID == "" {
		rejectCookieLabel(w, err)
		return
	}
	if !attempted || !cookieLabelResultScope(result, input, actor) {
		rejectCookieLabel(w, identityhttp.ErrUnavailable)
		return
	}
	h.writeResult(w, ctx, input, result, err, delivery)
}

func (h cookieLabelHandler) decode(ctx context.Context, original *http.Request) (CookieLabelUpdateRequest, identityhttp.NetworkFacts, error) {
	var zero CookieLabelUpdateRequest
	var none identityhttp.NetworkFacts
	r := original.WithContext(ctx)
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, none, identityhttp.ErrInvalidInput
	}
	for name := range r.Header {
		if strings.EqualFold(name, "Trailer") || strings.EqualFold(name, "X-API-Key") {
			return zero, none, identityhttp.ErrInvalidInput
		}
	}
	key, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	keyLength := len(accountSetSingleHeader(r.Header, "Idempotency-Key"))
	if err != nil || keyLength < 16 || keyLength > 128 {
		if ctx.Err() != nil {
			return zero, none, ctx.Err()
		}
		return zero, none, identityhttp.ErrInvalidInput
	}
	facts, err := h.network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || facts.TenantID() == "" {
		return zero, none, getFailure{status: 421, code: "misdirected_request"}
	}
	if _, err = h.guard.CheckBound(r, identityhttp.Origin(facts.Origin())); err != nil {
		return zero, none, getFailure{status: 403, code: "origin_denied"}
	}
	wire, found, err := h.decoder.CookieBearer(r, h.name, identityhttp.HeaderOptional)
	if err != nil {
		return zero, none, err
	}
	if !found {
		return zero, none, session.ErrUnauthenticated
	}
	for _, cookie := range r.Cookies() {
		name := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(cookie.Name), "-", ""), "_", "")
		if name == "idempotencykey" {
			return zero, none, identityhttp.ErrInvalidInput
		}
	}
	token, err := session.ParseToken(wire.Token())
	if err != nil {
		return zero, none, identityhttp.ErrInvalidInput
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return zero, none, identityhttp.ErrInvalidInput
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	// Body reads can populate trailers on the transport's original request,
	// including replacing a nil map that WithContext could not share.
	if err != nil || len(original.Trailer) != 0 || len(r.Trailer) != 0 {
		if r.Context().Err() != nil {
			return zero, none, r.Context().Err()
		}
		return zero, none, identityhttp.ErrInvalidInput
	}
	for name := range fields {
		if name != "sessionID" && name != "expectedVersion" && name != "deviceLabel" {
			return zero, none, identityhttp.ErrInvalidInput
		}
	}
	var id string
	var version uint64
	if json.Unmarshal(fields["sessionID"], &id) != nil || !accountSetSessionLocator(id) ||
		json.Unmarshal(fields["expectedVersion"], &version) != nil || version == 0 || version == ^uint64(0) {
		return zero, none, identityhttp.ErrInvalidInput
	}
	var label *string
	if raw, present := fields["deviceLabel"]; present && (json.Unmarshal(raw, &label) != nil || label == nil ||
		len(*label) > 128 || !utf8.ValidString(*label) || strings.ContainsFunc(*label, unicode.IsControl)) {
		return zero, none, identityhttp.ErrInvalidInput
	}
	proof, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, none, session.ErrCSRFDenied
	}
	input := CookieLabelUpdateRequest{TenantID: facts.TenantID(), Credential: credential, Proof: proof,
		IdempotencyKey: key, SessionID: id, ExpectedVersion: version}
	if label != nil {
		input.DeviceLabel = *label
	}
	return input, facts, nil
}

func cookieLabelResultScope(out session.CookieUpdateResult, input CookieLabelUpdateRequest, actor identity.UserID) bool {
	q := out.Recovery
	_, err := identity.ParseCommandID(string(out.CommandID))
	return err == nil && q.CommandID == out.CommandID && q.TenantID == input.TenantID && q.UserID == actor &&
		q.ActorID == identity.ActorID(actor) && q.ActorKind == authorization.SubjectUser && q.OperationID == cookieLabelUpdateOperation &&
		q.RecordID == input.SessionID && q.LinkMode == 0
}

func (h cookieLabelHandler) writeResult(w http.ResponseWriter, ctx context.Context, input CookieLabelUpdateRequest, out session.CookieUpdateResult, err error, delivery *readDelivery) {
	result := cookieLabelResponse{CommandID: string(out.CommandID)}
	switch out.CommitOutcome {
	case identity.CommitOutcomeCommitted:
		result.CommitOutcome = "committed"
		if err != nil {
			result.Error = "unavailable"
			writeCookieLabel(w, 503, result)
			return
		}
		if out.Replayed {
			if _, revealed := out.Synchronizer(); revealed == nil || !out.DeliveryValidUntil().IsZero() || out.Session != (session.Session{}) || out.Device != (session.Device{}) {
				rejectCookieLabel(w, identityhttp.ErrUnavailable)
				return
			}
			writeCookieLabel(w, 200, result)
			return
		}
	case identity.CommitOutcomeConflict, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeInProgress, identity.CommitOutcomeUnknown:
		if _, revealed := out.Synchronizer(); revealed == nil || !out.DeliveryValidUntil().IsZero() || out.Session != (session.Session{}) || out.Device != (session.Device{}) {
			rejectCookieLabel(w, identityhttp.ErrUnavailable)
			return
		}
		status, code := 409, "conflict"
		result.CommitOutcome = "conflict"
		switch out.CommitOutcome {
		case identity.CommitOutcomeInProgress:
			code = "in_progress"
			result.CommitOutcome = "in_progress"
			if out.RetryAfter > 0 {
				refreshRetryAfter(w, out.RetryAfter)
			}
		case identity.CommitOutcomeNotCommitted:
			status, code = 503, "unavailable"
			result.CommitOutcome = "not_committed"
		case identity.CommitOutcomeUnknown:
			status, code = 503, "unavailable"
			result.CommitOutcome = "unknown"
		}
		result.Error = code
		writeCookieLabel(w, status, result)
		return
	default:
		rejectCookieLabel(w, identityhttp.ErrUnavailable)
		return
	}
	proof, proofErr := out.Synchronizer()
	spec, specErr := out.Session.Bindings()
	d := out.Device
	if proofErr != nil || specErr != nil || spec.SessionID != input.SessionID || spec.TenantID != input.TenantID || spec.UserID != out.Recovery.UserID ||
		spec.Version != input.ExpectedVersion+1 || d.SessionID != spec.SessionID || d.Label != input.DeviceLabel || !d.Current || d.Inactive ||
		!adminSessionListInstant(d.LastSeenAt) || !adminSessionListInstant(d.ExpiresAt) || !d.LastSeenAt.Equal(spec.LastActivityAt) || !d.ExpiresAt.After(d.LastSeenAt) {
		rejectCookieLabel(w, identityhttp.ErrUnavailable)
		return
	}
	delivery.valid = func() bool {
		now := h.now()
		return ctx.Err() == nil && !now.IsZero() && now.Before(out.DeliveryValidUntil()) && now.Before(d.ExpiresAt)
	}
	if !delivery.current() {
		rejectCookieLabel(w, identityhttp.ErrUnavailable)
		return
	}
	wire, revealErr := proof.Reveal()
	if revealErr != nil {
		rejectCookieLabel(w, identityhttp.ErrUnavailable)
		return
	}
	device := adminSessionListDevice(d)
	result.Session = &cookieLabelSession{ID: spec.SessionID, Version: spec.Version}
	result.Device = &device
	delivery.sessionVersion = strconv.FormatUint(spec.Version, 10)
	delivery.synchronizer = wire
	writeCookieLabel(w, 200, result)
}

func rejectCookieLabel(w http.ResponseWriter, err error) {
	var failure getFailure
	var conflict identity.ConflictError
	var unknown identity.UnknownCommitError
	status, code := selfSessionListError(err)
	out := cookieLabelResponse{}
	switch {
	case errors.As(err, &failure):
		status, code = failure.status, failure.code
		if failure.retry > 0 {
			refreshRetryAfter(w, failure.retry)
		}
	case errors.As(err, &conflict):
		status, code = 409, "conflict"
	case errors.As(err, &unknown):
		out.CommitOutcome = "unknown"
	}
	out.Error = code
	writeCookieLabel(w, status, out)
}

func writeCookieLabel(w http.ResponseWriter, status int, out cookieLabelResponse) {
	body, err := json.Marshal(out)
	if err != nil {
		response(w, 503, `{"error":"unavailable"}`)
		return
	}
	response(w, status, string(body))
}
