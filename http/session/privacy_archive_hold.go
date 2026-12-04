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

const privacyArchiveHoldPlaceOperation = "identity.privacy-export.hold-place"
const privacyArchiveHoldReleaseOperation = "identity.privacy-export.hold-release"
const privacyArchiveHoldPlacePath = "/v1/privacy-export/hold-place"
const privacyArchiveHoldReleasePath = "/v1/privacy-export/hold-release"

// PrivacyArchiveHoldInput borrows the original ordinary-session custody and
// exact keyed hold proposal for one bounded native call. TenantID comes only
// from trusted network mapping; UserID selects the subject, never the actor.
// The input grants no authority and must not be logged, persisted or retained.
type PrivacyArchiveHoldInput struct {
	TenantID        identity.TenantID
	UserID          identity.UserID
	Bearer          authentication.BearerCredential
	CSRF            session.CSRFToken
	Key             identity.IdempotencyKey
	ExpectedVersion uint64
	Reason          string
}

// Format suppresses credentials, the original request key and private intent.
func (PrivacyArchiveHoldInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.PrivacyArchiveHoldInput(redacted)")
}

// MarshalJSON denies implicit original-credential serialization.
func (PrivacyArchiveHoldInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text and map-key credential export.
func (PrivacyArchiveHoldInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyArchiveHoldResult contains only the original committed receipt,
// including on an exact keyed replay. It does not report current hold state
// or prove that an archive was erased or republished. An error invalidates
// the entire result, including any apparent success fields.
type PrivacyArchiveHoldResult struct {
	CommandID   identity.CommandID `json:"commandID"`
	HoldVersion uint64             `json:"holdVersion"`
	AuditID     string             `json:"auditID"`
}

// PrivacyArchiveHoldNative owns current fresh original-session authentication,
// stored CSRF, administrator and target authority, allowed reasons and durable
// hold fencing. It calls admission synchronously exactly once with its derived
// authenticated actor after authorization and before keyed work or mutation.
// It must honor admission errors and cancellation, never retain the callback,
// support concurrent bounded calls and return only genuine committed receipts.
type PrivacyArchiveHoldNative interface {
	ChangePrivacyArchiveHoldWithAdmission(context.Context, PrivacyArchiveHoldInput, bool, func(context.Context, identity.UserID) error) (PrivacyArchiveHoldResult, error)
}

// PrivacyArchiveHoldRate borrows the configured shared audited rate.admin
// owner for the exact place or release operation. Success has no retry hint;
// ErrRateLimited requires 1..60 whole seconds. Other errors and malformed
// retry hints fail closed without advertising a retry.
type PrivacyArchiveHoldRate interface {
	Configured() bool
	AdmitPrivacyArchiveHold(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// PrivacyArchiveHoldConfig selects one detached hold operation. Network and
// origins are copied immutable policies; Native and Rate are borrowed concurrent
// owners that must outlive requests. MaximumDuration is 1ms..30s and never
// extends an inbound deadline. OriginalCookieName selects only the original
// ordinary __Host- cookie, not an impersonation or account-set credential.
type PrivacyArchiveHoldConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             PrivacyArchiveHoldNative
	Rate               PrivacyArchiveHoldRate
	MaximumDuration    time.Duration
}

// NewPrivacyArchiveHoldPlaceOperation constructs the canonical
// identity/reference-owned POST descriptor without IO or route mounting.
// It requires an exact mapped HTTPS tenant, explicit trusted Origin, original
// cookie, stored-session X-CSRF-Token and one exact Idempotency-Key. Strict JSON
// contains only userID, expectedVersion and reason. No response changes cookies
// or discloses credentials, private intent or backend diagnostics.
func NewPrivacyArchiveHoldPlaceOperation(c PrivacyArchiveHoldConfig) (identityhttp.OperationDescriptor, error) {
	return newPrivacyArchiveHoldOperation(c, true)
}

// NewPrivacyArchiveHoldReleaseOperation constructs the separately selected
// canonical release POST with the same original-custody requirements as Place.
// A committed release receipt is not a claim that earlier downloads revive.
func NewPrivacyArchiveHoldReleaseOperation(c PrivacyArchiveHoldConfig) (identityhttp.OperationDescriptor, error) {
	return newPrivacyArchiveHoldOperation(c, false)
}

func newPrivacyArchiveHoldOperation(c PrivacyArchiveHoldConfig, held bool) (identityhttp.OperationDescriptor, error) {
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
	operation, path := privacyArchiveHoldReleaseOperation, privacyArchiveHoldReleasePath
	if held {
		operation, path = privacyArchiveHoldPlaceOperation, privacyArchiveHoldPlacePath
	}
	h := privacyArchiveHoldHandler{network: network, decoder: decoder, origin: origins, csrf: csrf, cookie: name,
		native: c.Native, rate: c.Rate, duration: c.MaximumDuration, operation: operation, path: path, held: held}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/reference", OperationID: operation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = privacyArchiveHoldWire(name, operation)
	return op, nil
}

type privacyArchiveHoldHandler struct {
	network   *identityhttp.NetworkResolver
	decoder   *identityhttp.RequestDecoder
	origin    *identityhttp.OriginGuard
	csrf      *identityhttp.CSRFDecoder
	cookie    string
	native    PrivacyArchiveHoldNative
	rate      PrivacyArchiveHoldRate
	duration  time.Duration
	operation string
	path      string
	held      bool
}

func (h privacyArchiveHoldHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writePrivacyArchiveHoldError(w, 400, "invalid_request")
		return
	}
	if r.URL.Path != h.path || r.URL.EscapedPath() != h.path {
		writePrivacyArchiveHoldError(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writePrivacyArchiveHoldError(w, 405, "method_not_allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decode(r.WithContext(ctx))
	if err != nil {
		status, code := adminStatusError(err)
		writePrivacyArchiveHoldError(w, status, code)
		return
	}
	if ctx.Err() != nil {
		writePrivacyArchiveHoldError(w, 503, "unavailable")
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
		retry, admissionErr = h.rate.AdmitPrivacyArchiveHold(bounded, facts, h.operation, actor)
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
	result, err := h.native.ChangePrivacyArchiveHoldWithAdmission(ctx, input, h.held, admit)
	finished = true
	if ctx.Err() != nil {
		writePrivacyArchiveHoldError(w, 503, "unavailable")
		return
	}
	if !attempted {
		status, code := 503, "unavailable"
		if err != nil {
			status, code = privacyArchiveHoldNativeError(err)
		}
		writePrivacyArchiveHoldError(w, status, code)
		return
	}
	if admissionErr != nil {
		status, code := 503, "unavailable"
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) {
			status, code = 429, "rate_limited"
			w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		}
		writePrivacyArchiveHoldError(w, status, code)
		return
	}
	if err != nil {
		status, code := privacyArchiveHoldNativeError(err)
		writePrivacyArchiveHoldError(w, status, code)
		return
	}
	// Retain the admitted deadline, not a native child context that the owner
	// may cancel after committing the original hold receipt.
	if admittedUntil.IsZero() || !time.Now().Before(admittedUntil) {
		writePrivacyArchiveHoldError(w, 503, "unavailable")
		return
	}
	_, commandErr := identity.ParseCommandID(string(result.CommandID))
	if commandErr != nil || result.HoldVersion != input.ExpectedVersion+1 || !auditRetentionPolicyAuditID(result.AuditID) {
		writePrivacyArchiveHoldError(w, 503, "unavailable")
		return
	}
	body, err := json.Marshal(result)
	if err != nil || ctx.Err() != nil {
		writePrivacyArchiveHoldError(w, 503, "unavailable")
		return
	}
	response(w, 200, string(body))
}

func (h privacyArchiveHoldHandler) decode(r *http.Request) (PrivacyArchiveHoldInput, identityhttp.NetworkFacts, error) {
	var input PrivacyArchiveHoldInput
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
	if len(fields) != 3 {
		return input, empty, identityhttp.DecodeError{}
	}
	version, ok := auditRetentionPolicyUint(fields["expectedVersion"], 64)
	var user, reason string
	if !ok || version == ^uint64(0) || !adminStatusValue(fields["userID"], &user) || !adminStatusID(user) ||
		!adminStatusValue(fields["reason"], &reason) || !adminStatusReason(reason) {
		return input, empty, identityhttp.DecodeError{}
	}
	proof, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, empty, err
	}
	input = PrivacyArchiveHoldInput{TenantID: facts.TenantID(), UserID: identity.UserID(user), Bearer: bearer, CSRF: proof,
		Key: key, ExpectedVersion: version, Reason: reason}
	return input, facts, nil
}

func privacyArchiveHoldNativeError(err error) (int, string) {
	if errors.Is(err, session.ErrInvalidInput) {
		return http.StatusBadRequest, "invalid_request"
	}
	return adminStatusError(err)
}

func writePrivacyArchiveHoldError(w http.ResponseWriter, status int, code string) {
	body, err := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: code})
	if err != nil {
		response(w, 503, `{"error":"unavailable"}`)
		return
	}
	response(w, status, string(body))
}
