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
	"unicode/utf8"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const auditGetOperation = "identity.audit.get"
const auditGetPath = "/v1/audit/get"
const auditGetFieldValueBytes = 1 << 10 // go-audit's durable identity field ceiling.
const auditGetResponseBytes = 16 << 10  // Includes worst-case JSON escaping of both fields.

// AuditGetInput borrows original ordinary-session custody for one exact record
// in the trusted mapped tenant. It grants no authority and must not be retained.
type AuditGetInput struct {
	TenantID identity.TenantID
	Bearer   authentication.BearerCredential
	RecordID identity.AuditID
}

// Format prevents accidental credential and investigation-target disclosure.
func (AuditGetInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.AuditGetInput(redacted)")
}

// MarshalJSON denies implicit credential serialization.
func (AuditGetInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit text or map-key credential export.
func (AuditGetInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// AuditGetResult contains only the native permission-filtered record. An error
// invalidates the entire result, including any apparent projection.
type AuditGetResult struct {
	Record AuditGetRecord `json:"record"`
}

// AuditGetRecord is a caller-owned projection, never a raw audit record.
// TenantID is required by the canonical AuditProjection contract.
type AuditGetRecord struct {
	RecordID   identity.AuditID  `json:"recordID"`
	TenantID   identity.TenantID `json:"tenantID"`
	EventType  string            `json:"eventType"`
	OccurredAt time.Time         `json:"occurredAt"`
	Fields     []AuditGetField   `json:"fields"`
}

// AuditGetField preserves the native grant decision for actor.id or subject.id.
// A redacted field has an empty Value; no payload or diagnostic field is allowed.
type AuditGetField struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Redacted bool   `json:"redacted"`
}

// AuditGetNative owns fresh original-session authentication and exact record,
// event and field authorization. It calls admission synchronously once after
// authentication and before the record read, honors admission errors, never
// retains the callback, and supports concurrent bounded cancellable calls.
type AuditGetNative interface {
	AuditGetWithAdmission(context.Context, AuditGetInput, func(context.Context, identity.UserID) error) (AuditGetResult, error)
}

// AuditGetRate is the shared audited rate.admin owner, not a separate read
// budget. Success has no hint; ErrRateLimited requires 1..60 whole seconds.
// Every other error or malformed retry hint fails closed without a retry hint.
type AuditGetRate interface {
	Configured() bool
	AdmitAuditGet(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// AuditGetConfig selects one detached original-cookie read. Network is copied;
// borrowed Native and Rate must outlive requests and support concurrent calls.
// MaximumDuration is 1ms..30s and never extends an earlier inbound deadline.
type AuditGetConfig struct {
	Network            identityhttp.NetworkConfig
	OriginalCookieName string
	Native             AuditGetNative
	Rate               AuditGetRate
	MaximumDuration    time.Duration
}

// NewAuditGetOperation constructs only the canonical identity/reference-owned
// GET /v1/audit/get descriptor, without IO or implicit registration. The mapped
// HTTPS tenant and original ordinary cookie are the sole authority channel.
// Exactly recordID is accepted in query; bodies, alternate credentials, CSRF
// inputs and idempotency keys deny before native work. Central CORS remains the
// server's responsibility. Responses never alter cookies or expose raw records.
func NewAuditGetOperation(c AuditGetConfig) (identityhttp.OperationDescriptor, error) {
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
	h := auditGetHandler{network: network, decoder: decoder, cookie: name, native: c.Native, rate: c.Rate, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/reference", OperationID: auditGetOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: auditGetResponseBytes,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = auditGetWire(name)
	return op, nil
}

type auditGetHandler struct {
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	cookie   string
	native   AuditGetNative
	rate     AuditGetRate
	duration time.Duration
}

func (h auditGetHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeAuditGetError(w, 400, "invalid_request")
		return
	}
	if r.URL.Path != auditGetPath || r.URL.EscapedPath() != auditGetPath {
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
	result, err := h.native.AuditGetWithAdmission(ctx, input, func(bounded context.Context, actor identity.UserID) error {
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
		retry, admissionErr = h.rate.AdmitAuditGet(bounded, facts, actor)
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
	// Retain the native deadline, not its child context, which may be cancelled
	// on native return after the record and access audit are safely complete.
	if !attempted || admittedUntil.IsZero() || !time.Now().Before(admittedUntil) || !validAuditGetResult(result, input) {
		writeAuditGetError(w, 503, "unavailable")
		return
	}
	body, err := json.Marshal(result)
	if err != nil || len(body) > auditGetResponseBytes || ctx.Err() != nil || !time.Now().Before(admittedUntil) {
		writeAuditGetError(w, 503, "unavailable")
		return
	}
	response(w, 200, string(body))
}

func (h auditGetHandler) decode(r *http.Request) (AuditGetInput, identityhttp.NetworkFacts, error) {
	var input AuditGetInput
	var empty identityhttp.NetworkFacts
	// net/http owns the empty HTTP/2 stream framing; reading it here could
	// turn a bodyless point read into unbounded IO (admin_session_list.go).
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
	if len(query) != 1 || len(query["recordID"]) != 1 {
		return input, empty, identityhttp.DecodeError{}
	}
	recordID, err := identity.ParseAuditID(query.Get("recordID"))
	if err != nil {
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
	return AuditGetInput{TenantID: facts.TenantID(), Bearer: bearer, RecordID: recordID}, facts, nil
}

func validAuditGetResult(result AuditGetResult, input AuditGetInput) bool {
	r := result.Record
	if r.RecordID != input.RecordID || r.TenantID != input.TenantID || !r.RecordID.Valid() || !adminSessionListID(string(r.TenantID)) ||
		!adminSessionListInstant(r.OccurredAt) || len(r.EventType) < 1 || len(r.EventType) > 128 || len(r.Fields) != 2 {
		return false
	}
	// The native registered-event grammar is validAuditReadLabel in
	// reference/audit_get.go; only those event names can be projected.
	for _, c := range r.EventType {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	for i, name := range []string{"actor.id", "subject.id"} {
		field := r.Fields[i]
		if field.Name != name || field.Redacted && field.Value != "" || len(field.Value) > auditGetFieldValueBytes ||
			!utf8.ValidString(field.Value) || strings.ContainsRune(field.Value, '\x00') {
			return false
		}
	}
	return true
}

func writeAuditGetError(w http.ResponseWriter, status int, code string) {
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: code})
	response(w, status, string(body))
}
