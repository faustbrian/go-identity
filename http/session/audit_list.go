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

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const auditListOperation = "identity.audit.list"
const auditListPath = "/v1/audit/list"
const auditListResponseBytes = 8 << 20 // 500 Get-shaped records, including worst-case JSON escaping.
const auditListMaximumRange = 31 * 24 * time.Hour

// AuditListInput borrows original ordinary-session custody for one bounded
// recorded-time range in the mapped tenant. Cursor is an opaque native locator,
// never authority. This input must not be logged, persisted or retained.
type AuditListInput struct {
	TenantID identity.TenantID
	Bearer   authentication.BearerCredential
	From     time.Time
	To       time.Time
	Limit    uint32
	Cursor   string
}

// Format prevents accidental credential, cursor and investigation disclosure.
func (AuditListInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.AuditListInput(redacted)")
}

// MarshalJSON denies implicit original-credential serialization.
func (AuditListInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit text or map-key credential export.
func (AuditListInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// AuditListResult contains only caller-owned permission-filtered projections.
// Records must be nonnil, even for an empty page. Native recorded-time order
// is preserved; OccurredAt is not the pagination clock. NextCursor is opaque
// and empty at completion. An error invalidates the entire result.
type AuditListResult struct {
	Records    []AuditGetRecord `json:"records"`
	NextCursor string           `json:"nextCursor"`
}

// AuditListNative owns current fresh original-session authentication, exact
// list policy, event and field grants, stable cursor scope and recorded-time
// pagination. It calls admission synchronously once after authentication and
// before reading records, honors admission errors, never retains the callback,
// and supports concurrent bounded cancellable calls.
type AuditListNative interface {
	AuditListWithAdmission(context.Context, AuditListInput, func(context.Context, identity.UserID) error) (AuditListResult, error)
}

// AuditListRate borrows the shared audited rate.admin owner, not a separate
// list budget. Success has no hint; ErrRateLimited requires 1..60 whole seconds.
// Other errors and malformed retry hints fail closed without a retry hint.
type AuditListRate interface {
	Configured() bool
	AdmitAuditList(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// AuditListConfig selects one detached original-cookie list operation. Network
// is copied; borrowed Native and Rate must outlive requests and be concurrent.
// MaximumDuration is 1ms..30s and never extends an earlier inbound deadline.
type AuditListConfig struct {
	Network            identityhttp.NetworkConfig
	OriginalCookieName string
	Native             AuditListNative
	Rate               AuditListRate
	MaximumDuration    time.Duration
}

// NewAuditListOperation constructs the canonical identity/reference-owned
// GET /v1/audit/list descriptor without IO or implicit registration. The mapped
// HTTPS tenant and original ordinary cookie are the sole authority channel.
// Exactly from, to and limit are required; cursor is optional and nonempty when
// present. Bodies, alternate credentials, CSRF inputs, idempotency keys and
// caller actor/tenant overrides deny before native work. Central CORS remains
// the server's responsibility. No response changes cookies or exposes raw data.
func NewAuditListOperation(c AuditListConfig) (identityhttp.OperationDescriptor, error) {
	name := c.OriginalCookieName
	if adminStatusMissing(c.Native) || adminStatusMissing(c.Rate) || !c.Rate.Configured() ||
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
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h := auditListHandler{network: network, decoder: decoder, cookie: name, native: c.Native, rate: c.Rate, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/reference", OperationID: auditListOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: auditListResponseBytes,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = auditListWire(name)
	return op, nil
}

type auditListHandler struct {
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	cookie   string
	native   AuditListNative
	rate     AuditListRate
	duration time.Duration
}

func (h auditListHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeAuditGetError(w, 400, "invalid_request")
		return
	}
	if r.URL.Path != auditListPath || r.URL.EscapedPath() != auditListPath {
		writeAuditGetError(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeAuditGetError(w, 405, "method_not_allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decode(r.WithContext(ctx))
	if err != nil {
		status, code := adminStatusError(err)
		writeAuditGetError(w, status, code)
		return
	}
	var attempted, finished bool
	var admittedUntil time.Time
	var retry time.Duration
	var admissionErr error
	result, err := h.native.AuditListWithAdmission(ctx, input, func(bounded context.Context, actor identity.UserID) error {
		if attempted || finished || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || !adminStatusID(string(actor)) {
			attempted, retry, admissionErr = true, 0, identity.UnavailableError{}
			return admissionErr
		}
		outerDeadline, _ := ctx.Deadline()
		deadline, hasDeadline := bounded.Deadline()
		if !hasDeadline || deadline.After(outerDeadline) {
			attempted, retry, admissionErr = true, 0, identity.UnavailableError{}
			return admissionErr
		}
		attempted, admittedUntil = true, deadline
		retry, admissionErr = h.rate.AdmitAuditList(bounded, facts, actor)
		if bounded.Err() != nil || ctx.Err() != nil {
			retry, admissionErr = 0, identity.UnavailableError{}
			return admissionErr
		}
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
			return admissionErr
		}
		if admissionErr != nil || retry != 0 {
			retry, admissionErr = 0, identity.UnavailableError{}
		}
		return admissionErr
	})
	finished = true
	if ctx.Err() != nil {
		writeAuditGetError(w, 503, "unavailable")
		return
	}
	if admissionErr != nil {
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) {
			w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
			writeAuditGetError(w, 429, "rate_limited")
			return
		}
		writeAuditGetError(w, 503, "unavailable")
		return
	}
	if err != nil {
		status, code := adminStatusError(err)
		writeAuditGetError(w, status, code)
		return
	}
	// Like point reads, retain the native deadline rather than a child context
	// that the native owner cancels when its completed call returns.
	if !attempted || admittedUntil.IsZero() || !time.Now().Before(admittedUntil) || !validAuditListResult(result, input) {
		writeAuditGetError(w, 503, "unavailable")
		return
	}
	body, err := json.Marshal(result)
	if err != nil || len(body)+1 > auditListResponseBytes || ctx.Err() != nil || !time.Now().Before(admittedUntil) {
		writeAuditGetError(w, 503, "unavailable")
		return
	}
	response(w, 200, string(body))
}

func (h auditListHandler) decode(r *http.Request) (AuditListInput, identityhttp.NetworkFacts, error) {
	var input AuditListInput
	var empty identityhttp.NetworkFacts
	// net/http owns the empty HTTP/2 stream framing; reading it here could
	// turn a bodyless list into unbounded IO (audit_get.go).
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		r.ProtoMajor != 2 && r.Body != nil && r.Body != http.NoBody {
		return input, empty, identityhttp.DecodeError{}
	}
	for name := range r.Header {
		switch auditRetentionPolicyChannel(name) {
		case "csrftoken", "xcsrftoken", "idempotencykey", "xidempotencykey":
			return input, empty, identityhttp.DecodeError{}
		}
	}
	for _, cookie := range r.Cookies() {
		name := auditRetentionPolicyChannel(cookie.Name)
		if name == "csrftoken" || name == "xcsrftoken" || name == "idempotencykey" || name == "xidempotencykey" ||
			name == auditRetentionPolicyChannel(h.cookie) && cookie.Name != h.cookie {
			return input, empty, identityhttp.DecodeError{}
		}
	}
	query, err := h.decoder.Query(r)
	if err != nil {
		return input, empty, err
	}
	if len(query) < 3 || len(query) > 4 {
		return input, empty, identityhttp.DecodeError{}
	}
	for name, values := range query {
		if len(values) != 1 || name != "from" && name != "to" && name != "limit" && name != "cursor" {
			return input, empty, identityhttp.DecodeError{}
		}
	}
	from, fromOK := auditListInstant(query.Get("from"))
	to, toOK := auditListInstant(query.Get("to"))
	if !fromOK || !toOK || from.After(to) || to.Sub(from) > auditListMaximumRange {
		return input, empty, identityhttp.DecodeError{}
	}
	rawLimit := query.Get("limit")
	if len(rawLimit) < 1 || len(rawLimit) > 3 {
		return input, empty, identityhttp.DecodeError{}
	}
	limit, err := strconv.ParseUint(rawLimit, 10, 32)
	if err != nil || limit < 1 || limit > 500 || strconv.FormatUint(limit, 10) != rawLimit {
		return input, empty, identityhttp.DecodeError{}
	}
	cursor := query.Get("cursor")
	if _, present := query["cursor"]; present && cursor == "" || !auditListCursor(cursor) {
		return input, empty, identityhttp.DecodeError{}
	}
	facts, err := h.network.Resolve(r)
	if err != nil {
		var malformed identityhttp.DecodeError
		if errors.As(err, &malformed) {
			err = adminStatusMisdirected{}
		}
		return input, empty, err
	}
	if facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || facts.TenantID() == "" {
		return input, empty, adminStatusMisdirected{}
	}
	bearer, present, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderOptional)
	if err != nil {
		return input, empty, err
	}
	if !present {
		return input, empty, identity.ForbiddenError{}
	}
	return AuditListInput{TenantID: facts.TenantID(), Bearer: bearer, From: from, To: to, Limit: uint32(limit), Cursor: cursor}, facts, nil
}

func auditListInstant(raw string) (time.Time, bool) {
	if len(raw) < 20 || len(raw) > 30 || raw[len(raw)-1] != 'Z' {
		return time.Time{}, false
	}
	if len(raw) != 20 {
		if len(raw) < 22 || raw[19] != '.' {
			return time.Time{}, false
		}
		for i := 20; i < len(raw)-1; i++ {
			if raw[i] < '0' || raw[i] > '9' {
				return time.Time{}, false
			}
		}
	}
	instant, err := time.Parse(time.RFC3339Nano, raw)
	return instant, err == nil && adminSessionListInstant(instant)
}

func auditListCursor(cursor string) bool {
	if len(cursor) > 1024 {
		return false
	}
	for i := range len(cursor) {
		c := cursor[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validAuditListResult(result AuditListResult, input AuditListInput) bool {
	if result.Records == nil || len(result.Records) > int(input.Limit) || !auditListCursor(result.NextCursor) {
		return false
	}
	seen := make(map[identity.AuditID]struct{}, len(result.Records))
	for _, record := range result.Records {
		if _, duplicate := seen[record.RecordID]; duplicate {
			return false
		}
		if !validAuditGetResult(AuditGetResult{Record: record}, AuditGetInput{TenantID: input.TenantID, RecordID: record.RecordID}) {
			return false
		}
		seen[record.RecordID] = struct{}{}
	}
	// Native pagination uses RecordedAt, which the safe public record omits.
	// OccurredAt cannot establish order or membership in the requested range.
	return true
}
