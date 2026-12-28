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

	"github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// AuditLegalHoldOperation names one of the three legal-hold routes.
type AuditLegalHoldOperation string

const (
	// AuditLegalHoldCreate creates a hold under one Idempotency-Key.
	AuditLegalHoldCreate AuditLegalHoldOperation = "identity.audit-retention.legal-hold.create"
	// AuditLegalHoldUpdate replaces the active hold version under one key.
	AuditLegalHoldUpdate AuditLegalHoldOperation = "identity.audit-retention.legal-hold.update"
	// AuditLegalHoldRelease releases the active hold version without a key.
	AuditLegalHoldRelease AuditLegalHoldOperation = "identity.audit-retention.legal-hold.release"
)

func (op AuditLegalHoldOperation) path() string {
	return "/v1/audit-retention/legal-hold/" + string(op)[strings.LastIndexByte(string(op), '.')+1:]
}

func (op AuditLegalHoldOperation) keyed() bool { return op != AuditLegalHoldRelease }

// AuditLegalHoldInput borrows original ordinary-session custody and one exact
// hold command for a bounded native call. TenantID is mapped by trusted network
// policy. Key is set for create and update and zero for release. Release
// carries no scope or expiry. This input grants no authority and must not be
// logged, persisted or retained.
type AuditLegalHoldInput struct {
	Operation       AuditLegalHoldOperation
	TenantID        identity.TenantID
	Bearer          authentication.BearerCredential
	CSRF            session.CSRFToken
	Key             identity.IdempotencyKey
	HoldID          string
	ExpectedVersion uint64
	Authority       string
	Reason          string
	RecordIDs       []string
	RecordedFrom    time.Time
	RecordedBefore  time.Time
	Actions         []string
	ExpiresAt       time.Time
}

// Format suppresses credentials, the request key and private intent.
func (AuditLegalHoldInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.AuditLegalHoldInput(redacted)")
}

// MarshalJSON denies implicit original-credential serialization.
func (AuditLegalHoldInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text and map-key credential export.
func (AuditLegalHoldInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AuditLegalHoldResult identifies only a genuinely committed hold revision
// and its protected audit. An error invalidates the whole result.
type AuditLegalHoldResult struct {
	HoldID      string `json:"holdID"`
	HoldVersion uint64 `json:"holdVersion"`
	AuditID     string `json:"auditID"`
}

// AuditLegalHoldNative owns fresh original-session authentication, exact
// privacy-administrator policy, stored-session CSRF and code allowlisting.
// It calls admission synchronously exactly once with its authenticated actor
// after authorization and before any request-key work or mutation, honors
// admission errors and never retains the callback. Only a genuine committed
// receipt may produce a result, including an exact replay.
type AuditLegalHoldNative interface {
	ChangeAuditLegalHoldWithAdmission(context.Context, AuditLegalHoldInput, func(context.Context, identity.UserID) error) (AuditLegalHoldResult, error)
}

// AuditLegalHoldRate borrows the shared audited rate.admin owner. Each call
// names the exact hold operation being admitted. Success has no retry hint;
// ErrRateLimited requires 1..60 whole seconds.
type AuditLegalHoldRate interface {
	Configured() bool
	AdmitAuditLegalHold(ctx context.Context, facts identityhttp.NetworkFacts, operationID string, actor identity.UserID) (time.Duration, error)
}

// AuditLegalHoldConfig selects the three detached legal-hold operations with
// the same custody rules as the policy update. MaximumDuration is 1ms..30s.
type AuditLegalHoldConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             AuditLegalHoldNative
	Rate               AuditLegalHoldRate
	MaximumDuration    time.Duration
}

// NewAuditLegalHoldOperations constructs the canonical identity/reference
// POST descriptors for create, update and release, without IO or mounting.
// Each requires the exact mapped HTTPS tenant, an explicit trusted Origin,
// the original cookie and the stored-session X-CSRF-Token. Create and update
// require exactly one Idempotency-Key; release forbids one. Strict JSON
// admits only the operation's fields.
func NewAuditLegalHoldOperations(c AuditLegalHoldConfig) ([]identityhttp.OperationDescriptor, error) {
	name := c.OriginalCookieName
	if adminStatusMissing(c.Native) || adminStatusMissing(c.Rate) || !c.Rate.Configured() ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		len(name) <= len("__Host-") || len(name) > 128 || !strings.HasPrefix(name, "__Host-") ||
		name == accountSetBrowserCookieName || strings.HasPrefix(name, "__Host-identity-account-slot-") ||
		name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" ||
		(&http.Cookie{Name: name, Value: "x", Path: "/", Secure: true}).Valid() != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	var out []identityhttp.OperationDescriptor
	for _, op := range []AuditLegalHoldOperation{AuditLegalHoldCreate, AuditLegalHoldUpdate, AuditLegalHoldRelease} {
		h := auditLegalHoldHandler{op: op, network: network, decoder: decoder, origin: origins, csrf: csrf, cookie: name, native: c.Native, rate: c.Rate, duration: c.MaximumDuration}
		descriptor, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "identity/reference", OperationID: string(op), Handler: h,
			CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384,
		})
		if err != nil {
			return nil, err
		}
		descriptor.Wire = auditLegalHoldWire(op, name)
		out = append(out, descriptor)
	}
	return out, nil
}

type auditLegalHoldHandler struct {
	op       AuditLegalHoldOperation
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	origin   *identityhttp.OriginGuard
	csrf     *identityhttp.CSRFDecoder
	cookie   string
	native   AuditLegalHoldNative
	rate     AuditLegalHoldRate
	duration time.Duration
}

func (h auditLegalHoldHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeAuditRetentionPolicyError(w, 400, "invalid_request")
		return
	}
	path := h.op.path()
	if r.URL.Path != path || r.URL.EscapedPath() != path {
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
		retry, admissionErr = h.rate.AdmitAuditLegalHold(bounded, facts, string(h.op), actor)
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
	result, err := h.native.ChangeAuditLegalHoldWithAdmission(ctx, input, admit)
	finished = true
	// Cancellation after the owner returned does not undo its commit.
	cancelled := ctx.Err() != nil
	if !attempted {
		status, code := 503, "unavailable"
		if err != nil && !cancelled {
			status, code = auditRetentionPolicyNativeError(err)
		}
		writeAuditRetentionPolicyError(w, status, code)
		return
	}
	if admissionErr != nil {
		status, code := 503, "unavailable"
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) && !cancelled {
			status, code = 429, "rate_limited"
			w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		}
		writeAuditRetentionPolicyError(w, status, code)
		return
	}
	if err != nil {
		status, code := 503, "unavailable"
		if !cancelled {
			status, code = auditRetentionPolicyNativeError(err)
		}
		writeAuditRetentionPolicyError(w, status, code)
		return
	}
	// An error-free, exactly bound result is a definite commit even when the
	// admitted deadline, which never outlives the caller's, has since passed.
	if result.HoldID != input.HoldID || result.HoldVersion != input.ExpectedVersion+1 || !auditRetentionPolicyAuditID(result.AuditID) {
		writeAuditRetentionPolicyError(w, 503, "unavailable")
		return
	}
	if admittedUntil.IsZero() {
		writeAuditRetentionPolicyError(w, 503, "unavailable")
		return
	}
	body, err := json.Marshal(result)
	if err != nil {
		writeAuditRetentionPolicyError(w, 503, "unavailable")
		return
	}
	response(w, 200, string(body))
}

func (h auditLegalHoldHandler) decode(r *http.Request) (AuditLegalHoldInput, identityhttp.NetworkFacts, error) {
	var input AuditLegalHoldInput
	var empty identityhttp.NetworkFacts
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return input, empty, identityhttp.DecodeError{}
	}
	for name := range r.Header {
		switch auditRetentionPolicyChannel(name) {
		case "authorization", "proxyauthorization", "xapikey", "xidempotencykey", "trailer":
			return input, empty, identityhttp.DecodeError{}
		case "idempotencykey":
			if !h.op.keyed() || !strings.EqualFold(name, "Idempotency-Key") {
				return input, empty, identityhttp.DecodeError{}
			}
		case "csrftoken", "xcsrftoken":
			if !strings.EqualFold(name, "X-CSRF-Token") {
				return input, empty, identityhttp.DecodeError{}
			}
		}
	}
	if h.op.keyed() {
		key, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
		if err != nil {
			return input, empty, err
		}
		input.Key = key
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
	if !h.decodeFields(fields, &input) {
		return input, empty, identityhttp.DecodeError{}
	}
	proof, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, empty, err
	}
	input.Operation, input.TenantID, input.Bearer, input.CSRF = h.op, facts.TenantID(), bearer, proof
	return input, facts, nil
}

// decodeFields admits exactly the operation's fields. Native owners
// canonicalize and validate scope, codes and bounds.
func (h auditLegalHoldHandler) decodeFields(fields map[string]json.RawMessage, input *AuditLegalHoldInput) bool {
	allowed := map[string]bool{"holdID": true, "authority": true, "reason": true}
	if h.op != AuditLegalHoldCreate {
		allowed["expectedVersion"] = true
	}
	if h.op != AuditLegalHoldRelease {
		for _, name := range []string{"recordIDs", "recordedFrom", "recordedBefore", "actions", "expiresAt"} {
			allowed[name] = true
		}
	}
	for name := range fields {
		if !allowed[name] {
			return false
		}
	}
	if !adminStatusValue(fields["holdID"], &input.HoldID) || !auditLegalHoldID(input.HoldID) ||
		!adminStatusValue(fields["authority"], &input.Authority) || !adminStatusReason(input.Authority) ||
		!adminStatusValue(fields["reason"], &input.Reason) || !adminStatusReason(input.Reason) {
		return false
	}
	if h.op != AuditLegalHoldCreate {
		version, ok := auditRetentionPolicyUint(fields["expectedVersion"], 64)
		if !ok || version == ^uint64(0) {
			return false
		}
		input.ExpectedVersion = version
	}
	if h.op == AuditLegalHoldRelease {
		return true
	}
	instant := func(name string, out *time.Time) bool {
		raw, present := fields[name]
		if !present {
			return true
		}
		var value string
		if !adminStatusValue(raw, &value) || !adminStatusInstant(value) {
			return false
		}
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if err != nil || parsed.Nanosecond()%1000 != 0 {
			return false
		}
		*out = parsed.UTC()
		return true
	}
	list := func(name string, out *[]string) bool {
		raw, present := fields[name]
		if !present {
			return true
		}
		return json.Unmarshal(raw, out) == nil && len(*out) > 0
	}
	return instant("recordedFrom", &input.RecordedFrom) && instant("recordedBefore", &input.RecordedBefore) && instant("expiresAt", &input.ExpiresAt) &&
		list("recordIDs", &input.RecordIDs) && list("actions", &input.Actions)
}

func auditLegalHoldID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i, ch := range []byte(id) {
		alnum := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9'
		if !alnum && (i == 0 || ch != '.' && ch != '_' && ch != ':' && ch != '-') {
			return false
		}
	}
	return true
}
