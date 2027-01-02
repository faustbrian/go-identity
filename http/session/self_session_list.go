package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const selfSessionListOperation = "identity.session.list"
const selfSessionListPath = "/v1/session/list"

// SelfSessionListOwner supplies primary admission and current self-list policy.
// It calls the synchronous quota callback exactly once before reading an
// authorized page, never retains it, and honors its error. Successful results
// preserve the verified original's exclusive expiry. The owner is borrowed,
// honors cancellation and must support concurrent requests.
type SelfSessionListOwner interface {
	ListWithAdmission(context.Context, session.ListRequest, func(context.Context, identity.UserID) error) (session.AdmittedListResult, error)
}

// SelfSessionListConfig selects one original host-only cookie and the existing
// shared safe-rate limiter. Now is a trusted prompt concurrency-safe clock in
// the same time domain as Native. MaximumDuration is 1ms..30s; earlier
// deadlines win. Borrowed dependencies must outlive the handler.
type SelfSessionListConfig struct {
	Network            identityhttp.NetworkConfig
	OriginalCookieName string
	Native             SelfSessionListOwner
	Rate               *identityhttp.SafeRateLimiter
	Now                func() time.Time
	MaximumDuration    time.Duration
}

// NewSelfSessionListOperation constructs the opt-in GET /v1/session/list.
// It does not register routes or perform IO. Only the exact original cookie
// on a mapped HTTPS tenant can admit the owner. It returns metadata only,
// never changes cookies, and denies if the original admission expires before
// response commitment.
func NewSelfSessionListOperation(c SelfSessionListConfig) (identityhttp.OperationDescriptor, error) {
	return newSelfSessionListOperation(c, nil)
}

func newSelfSessionListOperation(c SelfSessionListConfig, versioned SelfSessionVersionedListOwner) (identityhttp.OperationDescriptor, error) {
	if adminStatusMissing(c.Native) || c.Rate == nil || !c.Rate.Configured() || c.Now == nil ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		!strings.HasPrefix(c.OriginalCookieName, "__Host-") || c.OriginalCookieName == "__Host-" || len(c.OriginalCookieName) > 128 ||
		c.OriginalCookieName == "__Host-identity_impersonation" || c.OriginalCookieName == "__Host-identity_impersonation_csrf" ||
		(&http.Cookie{Name: c.OriginalCookieName, Value: "x", Path: "/", Secure: true}).Valid() != nil {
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
	h := selfSessionListHandler{network: network, decoder: decoder, cookie: c.OriginalCookieName,
		native: c.Native, versioned: versioned, rate: c.Rate, now: c.Now, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: selfSessionListOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone},
		// Bound 100 display rows including JSON's maximum HTML escaping.
		MaximumSerializedBytes: 256 << 10,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = selfSessionListWire(c.OriginalCookieName)
	if versioned != nil {
		op.Wire, err = versionedSelfSessionListWire(c.OriginalCookieName)
		if err != nil {
			return identityhttp.OperationDescriptor{}, err
		}
	}
	return op, nil
}

// selfSessionListQueryStep runs between the idempotency-key check and the
// query parse. Tests replace it to end the request between the two.
var selfSessionListQueryStep = func() {}

type selfSessionListHandler struct {
	network   *identityhttp.NetworkResolver
	decoder   *identityhttp.RequestDecoder
	cookie    string
	native    SelfSessionListOwner
	versioned SelfSessionVersionedListOwner
	rate      *identityhttp.SafeRateLimiter
	now       func() time.Time
	duration  time.Duration
}

func (h selfSessionListHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	delivery := &readDelivery{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.serve(w, r, delivery)
	})
	serveSessionCookiesChecked(handler, w, r, func() []string { return nil }, delivery)
}

func (h selfSessionListHandler) serve(w http.ResponseWriter, r *http.Request, delivery *readDelivery) {
	if r == nil || r.URL == nil {
		writeAdminSessionListError(w, 400, "invalid_request")
		return
	}
	if r.URL.Path != selfSessionListPath || r.URL.EscapedPath() != selfSessionListPath {
		writeAdminSessionListError(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeAdminSessionListError(w, 405, "method_not_allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decode(r.WithContext(ctx))
	if err != nil {
		status, code := selfSessionListError(err)
		writeAdminSessionListError(w, status, code)
		return
	}
	outerDeadline, _ := ctx.Deadline()
	var attempted bool
	var admissionErr error
	var retry time.Duration
	admit := func(bounded context.Context, user identity.UserID) error {
		if attempted || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || !adminSessionListID(string(user)) {
			attempted, admissionErr = true, identityhttp.ErrUnavailable
			return admissionErr
		}
		attempted = true
		if deadline, ok := bounded.Deadline(); !ok || deadline.After(outerDeadline) {
			admissionErr = identityhttp.ErrUnavailable
			return admissionErr
		}
		admitted, rateErr := h.rate.Admit(bounded, facts, selfSessionListOperation, user)
		if errors.Is(rateErr, identityhttp.ErrRateLimited) && admitted.RetryAfter > 0 {
			retry, admissionErr = admitted.RetryAfter, rateErr
		} else if rateErr != nil || !admitted.Allowed {
			admissionErr = identityhttp.ErrUnavailable
		}
		return admissionErr
	}
	selectedVersion := r.URL.Query().Get("includeVersion") == "true"
	var result session.AdmittedListResult
	var versionedResult session.AdmittedVersionedListResult
	if selectedVersion {
		versionedResult, err = h.versioned.ListVersionedWithAdmission(ctx, input, admit)
	} else {
		result, err = h.native.ListWithAdmission(ctx, input, admit)
	}
	switch {
	case ctx.Err() != nil:
		writeAdminSessionListError(w, 503, "unavailable")
	case errors.Is(admissionErr, identityhttp.ErrRateLimited):
		seconds := retry / time.Second
		if retry%time.Second != 0 {
			seconds++
		}
		w.Header().Set("Retry-After", strconv.FormatInt(int64(seconds), 10))
		writeAdminSessionListError(w, 429, "rate_limited")
	case admissionErr != nil:
		writeAdminSessionListError(w, 503, "unavailable")
	case err != nil:
		status, code := selfSessionListError(err)
		writeAdminSessionListError(w, status, code)
	case !attempted:
		writeAdminSessionListError(w, 503, "unavailable")
	default:
		if selectedVersion {
			h.writeVersionedPage(w, ctx, input, versionedResult, delivery)
		} else {
			h.writePage(w, ctx, input, result, delivery)
		}
	}
}

func (h selfSessionListHandler) decode(r *http.Request) (session.ListRequest, identityhttp.NetworkFacts, error) {
	var empty session.ListRequest
	var noFacts identityhttp.NetworkFacts
	// The transport owns empty HTTP/2 stream framing; never read it here.
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		r.ProtoMajor != 2 && r.Body != nil && r.Body != http.NoBody {
		return empty, noFacts, identityhttp.DecodeError{}
	}
	for name := range r.Header {
		if strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "X-API-Key") || strings.EqualFold(name, "Trailer") {
			return empty, noFacts, identityhttp.DecodeError{}
		}
	}
	if _, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return empty, noFacts, err
	}
	selfSessionListQueryStep()
	query, err := h.decoder.Query(r)
	if err != nil {
		return empty, noFacts, err
	}
	for name := range query {
		if name != "limit" && name != "cursor" && name != "includeInactive" {
			if name == "includeVersion" && h.versioned != nil && (query.Get(name) == "true" || query.Get(name) == "false") {
				continue
			}
			return empty, noFacts, identityhttp.DecodeError{}
		}
	}
	rawLimit := query.Get("limit")
	limit, err := strconv.ParseUint(rawLimit, 10, 16)
	if err != nil || limit < 1 || limit > 100 || strconv.FormatUint(limit, 10) != rawLimit {
		return empty, noFacts, identityhttp.DecodeError{}
	}
	cursor := query.Get("cursor")
	if _, present := query["cursor"]; present && cursor == "" {
		return empty, noFacts, identityhttp.DecodeError{}
	}
	if _, _, valid := adminSessionListCursor(cursor); !valid {
		return empty, noFacts, identityhttp.DecodeError{}
	}
	inactive := query.Get("includeInactive")
	if _, present := query["includeInactive"]; present && inactive != "true" && inactive != "false" {
		return empty, noFacts, identityhttp.DecodeError{}
	}
	facts, err := h.network.Resolve(r)
	if err != nil {
		var malformed identityhttp.DecodeError
		if errors.As(err, &malformed) {
			err = adminStatusMisdirected{}
		}
		return empty, noFacts, err
	}
	if facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || facts.TenantID() == "" {
		return empty, noFacts, adminStatusMisdirected{}
	}
	bearer, present, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderOptional)
	if err != nil {
		return empty, noFacts, err
	}
	if !present {
		return empty, noFacts, session.ErrUnauthenticated
	}
	credential, ok := cookieCredential(session.ParseToken(bearer.Token()))
	if !ok {
		return empty, noFacts, identityhttp.DecodeError{}
	}
	correlation, err := identity.NewCommandID()
	if err != nil {
		return empty, noFacts, identityhttp.ErrUnavailable
	}
	return session.ListRequest{TenantID: facts.TenantID(), Credential: credential, CorrelationID: string(correlation),
		Cursor: cursor, Limit: uint16(limit), IncludeInactive: inactive == "true"}, facts, nil
}

type selfSessionListResponse struct {
	Sessions   []adminSessionListDevice `json:"sessions"`
	NextCursor string                   `json:"nextCursor,omitempty"`
}

func (h selfSessionListHandler) writePage(w http.ResponseWriter, ctx context.Context, input session.ListRequest, result session.AdmittedListResult, delivery *readDelivery) {
	delivery.valid = func() bool {
		now := h.now()
		return ctx.Err() == nil && !now.IsZero() && now.Before(result.AdmissionExpiresAt)
	}
	if !delivery.current() {
		writeAdminSessionListError(w, 503, "unavailable")
		return
	}
	out, valid := projectSelfSessionList(input, result.ListResult)
	if !valid {
		writeAdminSessionListError(w, 503, "unavailable")
		return
	}
	body, err := json.Marshal(out)
	if err != nil {
		writeAdminSessionListError(w, 503, "unavailable")
		return
	}
	response(w, 200, string(body))
}

func projectSelfSessionList(input session.ListRequest, result session.ListResult) (selfSessionListResponse, bool) {
	if result.Sessions == nil || len(result.Sessions) > int(input.Limit) {
		return selfSessionListResponse{}, false
	}
	start, scope, _ := adminSessionListCursor(input.Cursor)
	last := start
	current := false
	out := selfSessionListResponse{Sessions: make([]adminSessionListDevice, len(result.Sessions)), NextCursor: result.NextCursor}
	for i, device := range result.Sessions {
		if !adminSessionListID(device.SessionID) || device.SessionID <= last || !adminSessionListLabel(device.Label) ||
			!adminSessionListInstant(device.LastSeenAt) || !adminSessionListInstant(device.ExpiresAt) || !device.ExpiresAt.After(device.LastSeenAt) ||
			device.Inactive && (!input.IncludeInactive || device.Current) || current && device.Current {
			return selfSessionListResponse{}, false
		}
		current = current || device.Current
		last = device.SessionID
		out.Sessions[i] = adminSessionListDevice(device)
	}
	if result.NextCursor != "" {
		marker, nextScope, valid := adminSessionListCursor(result.NextCursor)
		if !valid || marker <= start || marker < last || input.Cursor != "" && scope != nextScope {
			return selfSessionListResponse{}, false
		}
		// The native cursor may advance past rows filtered from the view.
		if (input.IncludeInactive || len(result.Sessions) == int(input.Limit)) && (len(result.Sessions) != int(input.Limit) || marker != last) {
			return selfSessionListResponse{}, false
		}
	}
	return out, true
}

func selfSessionListError(err error) (int, string) {
	var unauthenticated identity.UnauthenticatedError
	if errors.Is(err, session.ErrUnauthenticated) || errors.As(err, &unauthenticated) {
		return 401, "unauthenticated"
	}
	return adminSessionListError(err)
}
