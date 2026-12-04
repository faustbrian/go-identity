package sessionhttp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const auditRetentionPolicyUpdateOperation = "identity.audit-retention.policy.update"
const auditRetentionPolicyUpdatePath = "/v1/audit-retention/policy/update"

// AuditRetentionPolicyUpdateInput borrows original ordinary-session custody
// and an exact keyed policy proposal for one bounded native call. TenantID is
// mapped by trusted network policy, never supplied by the caller. This input
// grants no authority and must not be logged, persisted or retained.
type AuditRetentionPolicyUpdateInput struct {
	TenantID              identity.TenantID
	Bearer                authentication.BearerCredential
	CSRF                  session.CSRFToken
	Key                   identity.IdempotencyKey
	ExpectedPolicyVersion uint64
	StandardDuration      time.Duration
	ProtectedDuration     time.Duration
	Reason                string
	EffectiveBoundary     time.Time
}

// Format suppresses credentials, the original request key and private intent.
func (AuditRetentionPolicyUpdateInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.AuditRetentionPolicyUpdateInput(redacted)")
}

// MarshalJSON denies implicit original-credential serialization.
func (AuditRetentionPolicyUpdateInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text and map-key credential export.
func (AuditRetentionPolicyUpdateInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AuditRetentionPolicyUpdateResult identifies only a genuinely committed next
// policy revision and its protected audit. It does not assert that a scheduled
// revision is already active or authorize retroactive deletion. An error
// invalidates the entire result, including any apparent success fields.
type AuditRetentionPolicyUpdateResult struct {
	PolicyVersion uint64 `json:"policyVersion"`
	AuditID       string `json:"auditID"`
}

// AuditRetentionPolicyUpdateNative owns current fresh original-session
// authentication, exact privacy-administrator policy, stored-session CSRF and
// reason allowlisting. It calls admission synchronously exactly once with its
// authenticated actor after authorization and before request-key resolution or
// mutation. It must honor admission errors, never retain the callback, honor
// cancellation, and support concurrent bounded calls. Only a genuine committed
// receipt may produce a successful result, including on an exact keyed replay.
type AuditRetentionPolicyUpdateNative interface {
	UpdateAuditRetentionPolicyWithAdmission(context.Context, AuditRetentionPolicyUpdateInput, func(context.Context, identity.UserID) error) (AuditRetentionPolicyUpdateResult, error)
}

// AuditRetentionPolicyUpdateRate borrows the configured shared audited
// rate.admin owner for this exact operation. Success has no retry hint;
// ErrRateLimited requires 1..60 whole seconds. Other errors and malformed
// retry hints fail closed without advertising a retry.
type AuditRetentionPolicyUpdateRate interface {
	Configured() bool
	AdmitAuditRetentionPolicyUpdate(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// AuditRetentionPolicyUpdateConfig selects one detached policy-update
// operation. Network and origins are copied immutable policies; Native and
// Rate are borrowed concurrent owners that must outlive requests.
// MaximumDuration is 1ms..30s and never extends an inbound deadline.
// OriginalCookieName selects only the original ordinary __Host- cookie.
type AuditRetentionPolicyUpdateConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             AuditRetentionPolicyUpdateNative
	Rate               AuditRetentionPolicyUpdateRate
	MaximumDuration    time.Duration
}

// NewAuditRetentionPolicyUpdateOperation constructs the canonical
// identity/reference-owned POST descriptor without IO or route mounting.
// An exact mapped HTTPS tenant, explicit trusted Origin, original cookie,
// stored-session X-CSRF-Token and one exact Idempotency-Key are required.
// Strict JSON contains only the five proposal fields; alternate credentials,
// query and trailers deny before native work. No response changes cookies or
// discloses credentials, private proposal fields or backend diagnostics.
func NewAuditRetentionPolicyUpdateOperation(c AuditRetentionPolicyUpdateConfig) (identityhttp.OperationDescriptor, error) {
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
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h := auditRetentionPolicyUpdateHandler{network: network, decoder: decoder, origin: origins, csrf: csrf, cookie: name, native: c.Native, rate: c.Rate, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/reference", OperationID: auditRetentionPolicyUpdateOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = auditRetentionPolicyUpdateWire(name)
	return op, nil
}

type auditRetentionPolicyUpdateHandler struct {
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	origin   *identityhttp.OriginGuard
	csrf     *identityhttp.CSRFDecoder
	cookie   string
	native   AuditRetentionPolicyUpdateNative
	rate     AuditRetentionPolicyUpdateRate
	duration time.Duration
}

func (h auditRetentionPolicyUpdateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeAuditRetentionPolicyError(w, 400, "invalid_request")
		return
	}
	if r.URL.Path != auditRetentionPolicyUpdatePath || r.URL.EscapedPath() != auditRetentionPolicyUpdatePath {
		writeAuditRetentionPolicyError(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAuditRetentionPolicyError(w, 405, "method_not_allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decode(r.WithContext(ctx))
	if err != nil {
		status, code := adminStatusError(err)
		writeAuditRetentionPolicyError(w, status, code)
		return
	}
	if ctx.Err() != nil {
		writeAuditRetentionPolicyError(w, 503, "unavailable")
		return
	}
	var attempted, finished bool
	var admittedUntil time.Time
	var retry time.Duration
	var admissionErr error
	admit := func(bounded context.Context, actor identity.UserID) error {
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
		attempted = true
		admittedUntil = deadline
		retry, admissionErr = h.rate.AdmitAuditRetentionPolicyUpdate(bounded, facts, actor)
		if bounded.Err() != nil || ctx.Err() != nil {
			retry, admissionErr = 0, identity.UnavailableError{}
			return admissionErr
		}
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) && retry >= time.Second && retry <= time.Minute && retry%time.Second == 0 {
			return admissionErr
		}
		if admissionErr != nil || retry != 0 {
			admissionErr = identity.UnavailableError{}
		}
		return admissionErr
	}
	result, err := h.native.UpdateAuditRetentionPolicyWithAdmission(ctx, input, admit)
	finished = true
	if ctx.Err() != nil {
		writeAuditRetentionPolicyError(w, 503, "unavailable")
		return
	}
	if !attempted {
		status, code := 503, "unavailable"
		if err != nil {
			status, code = auditRetentionPolicyNativeError(err)
		}
		writeAuditRetentionPolicyError(w, status, code)
		return
	}
	if admissionErr != nil {
		status, code := 503, "unavailable"
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) {
			status, code = 429, "rate_limited"
			w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		}
		writeAuditRetentionPolicyError(w, status, code)
		return
	}
	if err != nil {
		status, code := auditRetentionPolicyNativeError(err)
		writeAuditRetentionPolicyError(w, status, code)
		return
	}
	// Like the native last-login-method profile, retain the admitted deadline,
	// not a child context the native owner may cancel when its call returns.
	if admittedUntil.IsZero() || !time.Now().Before(admittedUntil) {
		writeAuditRetentionPolicyError(w, 503, "unavailable")
		return
	}
	if result.PolicyVersion != input.ExpectedPolicyVersion+1 || !auditRetentionPolicyAuditID(result.AuditID) {
		writeAuditRetentionPolicyError(w, 503, "unavailable")
		return
	}
	body, err := json.Marshal(result)
	if err != nil || ctx.Err() != nil {
		writeAuditRetentionPolicyError(w, 503, "unavailable")
		return
	}
	response(w, 200, string(body))
}

func (h auditRetentionPolicyUpdateHandler) decode(r *http.Request) (AuditRetentionPolicyUpdateInput, identityhttp.NetworkFacts, error) {
	var input AuditRetentionPolicyUpdateInput
	var empty identityhttp.NetworkFacts
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return input, empty, identityhttp.DecodeError{}
	}
	for name := range r.Header {
		switch auditRetentionPolicyChannel(name) {
		case "authorization", "proxyauthorization", "xapikey", "xidempotencykey", "trailer":
			return input, empty, identityhttp.DecodeError{}
		case "idempotencykey":
			if !strings.EqualFold(name, "Idempotency-Key") {
				return input, empty, identityhttp.DecodeError{}
			}
		case "csrftoken", "xcsrftoken":
			if !strings.EqualFold(name, "X-CSRF-Token") {
				return input, empty, identityhttp.DecodeError{}
			}
		}
	}
	key, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return input, empty, err
	}
	for _, cookie := range r.Cookies() {
		name := auditRetentionPolicyChannel(cookie.Name)
		if name == "idempotencykey" || name == "xidempotencykey" || name == "csrftoken" || name == "xcsrftoken" ||
			name == auditRetentionPolicyChannel(h.cookie) && cookie.Name != h.cookie {
			return input, empty, identityhttp.DecodeError{}
		}
	}
	facts, err := h.network.Resolve(r)
	if err != nil {
		var malformed identityhttp.DecodeError
		if errors.As(err, &malformed) {
			return input, empty, adminStatusMisdirected{}
		}
		return input, empty, err
	}
	if facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || facts.TenantID() == "" {
		return input, empty, adminStatusMisdirected{}
	}
	if _, err := h.origin.CheckBound(r, identityhttp.Origin(facts.Origin())); err != nil {
		return input, empty, err
	}
	bearer, _, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderRequired)
	if err != nil {
		return input, empty, err
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return input, empty, err
	}
	if len(fields) != 5 {
		return input, empty, identityhttp.DecodeError{}
	}
	version, ok := auditRetentionPolicyUint(fields["expectedPolicyVersion"], 64)
	if !ok || version == ^uint64(0) {
		return input, empty, identityhttp.DecodeError{}
	}
	standard, standardOK := auditRetentionPolicyUint(fields["standardDuration"], 63)
	protected, protectedOK := auditRetentionPolicyUint(fields["protectedDuration"], 63)
	var reason, boundary string
	if !standardOK || !protectedOK || !adminStatusValue(fields["reason"], &reason) || !adminStatusReason(reason) ||
		!adminStatusValue(fields["effectiveBoundary"], &boundary) || !adminStatusInstant(boundary) {
		return input, empty, identityhttp.DecodeError{}
	}
	effective, err := time.Parse(time.RFC3339Nano, boundary)
	if err != nil || effective.IsZero() || effective.Year() < 1 || effective.Year() > 9999 || effective.Nanosecond()%1000 != 0 {
		return input, empty, identityhttp.DecodeError{}
	}
	proof, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, empty, err
	}
	input = AuditRetentionPolicyUpdateInput{TenantID: facts.TenantID(), Bearer: bearer, CSRF: proof, Key: key,
		ExpectedPolicyVersion: version, StandardDuration: time.Duration(standard), ProtectedDuration: time.Duration(protected), Reason: reason, EffectiveBoundary: effective}
	return input, facts, nil
}

func auditRetentionPolicyUint(raw json.RawMessage, bits int) (uint64, bool) {
	// The native retention proposal binds exact integer nanoseconds and versions.
	// No float conversion or exponent/fraction normalization may change that intent.
	if len(raw) == 0 || raw[0] < '1' || raw[0] > '9' {
		return 0, false
	}
	for _, digit := range raw {
		if digit < '0' || digit > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseUint(string(raw), 10, bits)
	return value, err == nil
}

func auditRetentionPolicyChannel(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(name), "-", ""), "_", "")
}

func auditRetentionPolicyAuditID(value string) bool {
	// The native kernel's randomAuditID accepts canonical nonzero 128-bit
	// subject IDs or lowercase hexadecimal audit IDs (postgres/work_audit.go).
	if _, err := identity.ParseSubjectID(value); err == nil {
		return true
	}
	if len(value) != 32 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(decoded) != value {
		return false
	}
	for _, octet := range decoded {
		if octet != 0 {
			return true
		}
	}
	return false
}

func auditRetentionPolicyNativeError(err error) (int, string) {
	if errors.Is(err, session.ErrInvalidInput) {
		return http.StatusBadRequest, "invalid_request"
	}
	return adminStatusError(err)
}

func writeAuditRetentionPolicyError(w http.ResponseWriter, status int, code string) {
	body, err := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: code})
	if err != nil {
		response(w, 503, `{"error":"unavailable"}`)
		return
	}
	response(w, status, string(body))
}
