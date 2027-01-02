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
	primitive "github.com/faustbrian/go-password/v2"
)

const adminUserAnonymizePath = "/v1/user/anonymize"

// AdminUserAnonymizeInput borrows original ordinary-session custody and exact
// keyed intent for one synchronous native call. TenantID and Network come only
// from trusted network resolution; UserID selects the target, never the actor.
// Device is resolved signed browser correlation only when Password is present;
// it is neither the original device cookie nor authentication authority.
// Password copies share ownership and are destroyed when the native call ends.
// Native policy owns whether an initial password is required; retries may omit
// it. Do not retain, log or persist the input or its credential-bearing copies.
type AdminUserAnonymizeInput struct {
	TenantID       identity.TenantID
	Bearer         authentication.BearerCredential
	CSRF           session.CSRFToken
	IdempotencyKey identity.IdempotencyKey
	UserID         identity.UserID
	Reason         identity.PolicyReason
	Password       primitive.Secret
	Network        string
	Device         string
}

// Format withholds original credentials and private intent.
func (AdminUserAnonymizeInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.AdminUserAnonymizeInput(redacted)")
}

// MarshalJSON denies implicit credential serialization.
func (AdminUserAnonymizeInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies implicit text and map-key credential export.
func (AdminUserAnonymizeInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AdminUserAnonymizeService owns fresh original-session authentication, stored
// CSRF, administrator and target authority, password obligation, reason policy,
// retention and legal-hold fencing, keyed intent and durable pending admission.
// It invokes admission synchronously once with its derived authenticated actor
// after authorization and before keyed work, honors errors and cancellation,
// never retains the callback or input, and supports concurrent bounded calls.
// A committed result reports original pending admission, not completed cleanup.
type AdminUserAnonymizeService interface {
	AnonymizeUserWithAdmission(context.Context, AdminUserAnonymizeInput, func(context.Context, identity.UserID) error) (identity.CommandResult, error)
}

// AdminUserAnonymizeRate borrows the configured shared audited rate.admin
// owner. Success has no retry hint; ErrRateLimited requires 1..60 whole seconds.
// Other errors and malformed hints fail closed without advertising a retry.
type AdminUserAnonymizeRate interface {
	Configured() bool
	AdmitUserAnonymize(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// AdminUserAnonymizeConfig selects the detached original-cookie transport.
// Network, origins and browser-device policy are copied immutable policies.
// Borrowed concurrent Native, Rate and prompt concurrency-safe Now must outlive
// requests. Device and Now are required; the signed device is acquired only for
// password-bearing attempts, never issued or renewed. MaximumDuration is
// 1ms..30s and never extends an inbound deadline. Only the original ordinary
// __Host- cookie may supply custody, not an impersonation or account-set grant.
type AdminUserAnonymizeConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             AdminUserAnonymizeService
	Rate               AdminUserAnonymizeRate
	MaximumDuration    time.Duration
	Device             session.BrowserDeviceConfig
	Now                func() time.Time
}

// NewAdminUserAnonymizeFeature constructs only the canonical identity-owned
// keyed POST /v1/user/anonymize, without IO or implicit registration. Exact
// mapped HTTPS, trusted Origin, original cookie, stored-session X-CSRF-Token
// and one Idempotency-Key are required. Strict bounded JSON accepts only userID,
// reason and optional password. No response issues cookies or discloses proofs,
// credentials, target identity, audit internals or client-supplied policy.
// Password-bearing requests additionally require the original signed device
// cookie bound to the exact mapped tenant/origin and configured clock.
func NewAdminUserAnonymizeFeature(c AdminUserAnonymizeConfig) (identityhttp.Feature, error) {
	name := c.OriginalCookieName
	if adminStatusMissing(c.Native) || adminStatusMissing(c.Rate) || !c.Rate.Configured() || c.Now == nil ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		len(name) <= len("__Host-") || len(name) > 128 || !strings.HasPrefix(name, "__Host-") ||
		name == accountSetBrowserCookieName || name == "__Host-identity_device" || strings.HasPrefix(name, "__Host-identity-account-slot-") ||
		name == "__Host-identity_impersonation" || name == "__Host-identity_impersonation_csrf" ||
		(&http.Cookie{Name: name, Value: "x", Path: "/", Secure: true}).Valid() != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	devices, err := session.NewBrowserDeviceCodec(c.Device)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origin, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h := adminUserAnonymizeHandler{network: network, decoder: decoder, origin: origin, csrf: csrf, cookie: name, native: c.Native, rate: c.Rate, duration: c.MaximumDuration, devices: devices, now: c.Now}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: identity.UserAnonymizeOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = adminUserAnonymizeWire(name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: []identityhttp.OperationDescriptor{op}})
}

type adminUserAnonymizeHandler struct {
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	origin   *identityhttp.OriginGuard
	csrf     *identityhttp.CSRFDecoder
	cookie   string
	native   AdminUserAnonymizeService
	rate     AdminUserAnonymizeRate
	duration time.Duration
	devices  *session.BrowserDeviceCodec
	now      func() time.Time
}

type adminUserAnonymizeResponse struct {
	CommandID              identity.CommandID `json:"commandID"`
	CommitOutcome          string             `json:"commitOutcome"`
	Status                 string             `json:"status"`
	CascadeID              identity.CascadeID `json:"cascadeID"`
	Generation             string             `json:"generation"`
	UserVersion            string             `json:"userVersion"`
	LegalHold              bool               `json:"legalHold"`
	LegalHoldVersion       string             `json:"legalHoldVersion"`
	RetentionPolicyVersion string             `json:"retentionPolicyVersion"`
}

func (h adminUserAnonymizeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	deny := func(status int, code string) {
		writeAdminStatus(w, status, adminStatusResponse{CommitOutcome: "none", Error: code})
	}
	if r == nil || r.URL == nil {
		deny(400, "invalid_request")
		return
	}
	if r.URL.Path != adminUserAnonymizePath || r.URL.EscapedPath() != adminUserAnonymizePath {
		deny(404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		deny(405, "method_not_allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decode(r.WithContext(ctx))
	if err != nil {
		status, code := adminStatusError(err)
		deny(status, code)
		return
	}
	defer input.Password.Destroy()
	var attempted, finished bool
	var actor identity.UserID
	var admittedUntil time.Time
	var retry time.Duration
	var admissionErr error
	admit := func(bounded context.Context, derived identity.UserID) error {
		if attempted || finished || bounded == nil || bounded.Err() != nil || ctx.Err() != nil || !adminStatusID(string(derived)) {
			attempted, retry, admissionErr = true, 0, identity.UnavailableError{}
			return admissionErr
		}
		outerDeadline, _ := ctx.Deadline()
		deadline, hasDeadline := bounded.Deadline()
		if !hasDeadline || deadline.After(outerDeadline) {
			attempted, retry, admissionErr = true, 0, identity.UnavailableError{}
			return admissionErr
		}
		attempted, actor, admittedUntil = true, derived, deadline
		retry, admissionErr = h.rate.AdmitUserAnonymize(bounded, facts, derived)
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
	result, err := h.native.AnonymizeUserWithAdmission(ctx, input, admit)
	input.Password.Destroy()
	finished = true
	// Cancellation after the owner returned does not undo its commit.
	cancelled := ctx.Err() != nil
	if !attempted {
		status, code := 503, "unavailable"
		if err != nil && !cancelled {
			status, code = privacyArchiveHoldNativeError(err)
		}
		deny(status, code)
		return
	}
	if admissionErr != nil {
		status, code := 503, "unavailable"
		if errors.Is(admissionErr, identityhttp.ErrRateLimited) && !cancelled {
			status, code = 429, "rate_limited"
			w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		}
		deny(status, code)
		return
	}
	boundResult := result.Validate() == nil && result.Binding.OperationID == identity.UserAnonymizeOperation &&
		result.Binding.TenantID == input.TenantID && result.Binding.UserID == input.UserID && result.Binding.ActorID == identity.ActorID(actor)
	// A bound result, alone or with its matching typed failure, is definite
	// even when the admitted deadline, which never outlives the caller's, has
	// passed since the owner returned, so it keeps its command and outcome.
	definite := boundResult && (err == nil || adminUserAnonymizeOutcomeError(result, err))
	// Once admitted, the owner may have committed: an answer it cannot back
	// is unknown, never none, and its unbound command is not echoed.
	unknown := func() {
		writeAdminStatus(w, 503, adminStatusResponse{CommitOutcome: logoutOutcome(identity.CommitOutcomeUnknown), Error: "unavailable"})
	}
	if !definite && (admittedUntil.IsZero() || !time.Now().Before(admittedUntil)) {
		unknown()
		return
	}
	if err != nil && (!boundResult || !adminUserAnonymizeOutcomeError(result, err)) {
		status, code := 503, "unavailable"
		if !cancelled {
			status, code = privacyArchiveHoldNativeError(err)
		}
		if status == 503 || errors.As(err, new(identity.InProgressError)) {
			// Only a typed refusal proves nothing committed; an attempt still
			// in progress may yet commit.
			unknown()
			return
		}
		deny(status, code)
		return
	}
	if !boundResult {
		unknown()
		return
	}
	if result.Outcome != identity.CommitOutcomeCommitted {
		status, code := 503, "unavailable"
		if result.Outcome == identity.CommitOutcomeConflict || result.Outcome == identity.CommitOutcomeNotCommitted || result.Outcome == identity.CommitOutcomeInProgress {
			status, code = 409, "conflict"
		}
		writeAdminStatus(w, status, adminStatusResponse{CommandID: result.Binding.CommandID, CommitOutcome: logoutOutcome(result.Outcome), Error: code})
		return
	}
	p := result.UserAnonymize
	out := adminUserAnonymizeResponse{CommandID: result.Binding.CommandID, CommitOutcome: "committed", Status: "pending", CascadeID: p.CascadeID,
		Generation: strconv.FormatUint(p.Generation, 10), UserVersion: strconv.FormatUint(p.UserVersion, 10), LegalHold: p.LegalHold,
		LegalHoldVersion: strconv.FormatUint(p.LegalHoldVersion, 10), RetentionPolicyVersion: strconv.FormatUint(p.RetentionPolicyVersion, 10)}
	body, err := json.Marshal(out)
	if err != nil {
		deny(503, "unavailable")
		return
	}
	response(w, 200, string(body))
}

// A typed native failure can accompany its original authorized observation.
// Its command and outcome must agree with the validated result; the error's
// command ID alone never supplies authority to disclose correlation.
func adminUserAnonymizeOutcomeError(result identity.CommandResult, err error) bool {
	switch result.Outcome {
	case identity.CommitOutcomeUnknown:
		failure, ok := errors.AsType[identity.UnknownCommitError](err)
		return ok && failure.CommandID == result.Binding.CommandID
	case identity.CommitOutcomeNotCommitted:
		failure, ok := errors.AsType[identity.NotCommittedError](err)
		return ok && failure.CommandID == result.Binding.CommandID
	case identity.CommitOutcomeConflict:
		failure, ok := errors.AsType[identity.ConflictError](err)
		return ok && failure.CommandID == result.Binding.CommandID
	case identity.CommitOutcomeInProgress:
		failure, ok := errors.AsType[identity.InProgressError](err)
		return ok && failure.CommandID == result.Binding.CommandID && failure.RetryAfter == result.RetryAfter
	default:
		return false
	}
}

func (h adminUserAnonymizeHandler) decode(r *http.Request) (AdminUserAnonymizeInput, identityhttp.NetworkFacts, error) {
	var input AdminUserAnonymizeInput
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
		if name == "idempotencykey" || name == "xidempotencykey" || name == "csrftoken" || name == "xcsrftoken" || name == auditRetentionPolicyChannel(h.cookie) && cookie.Name != h.cookie {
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
	defer func() {
		for _, raw := range fields {
			clear(raw)
		}
	}()
	if len(fields) < 2 || len(fields) > 3 {
		return input, empty, identityhttp.DecodeError{}
	}
	for name := range fields {
		if name != "userID" && name != "reason" && name != "password" {
			return input, empty, identityhttp.DecodeError{}
		}
	}
	var user, reason string
	if !adminStatusValue(fields["userID"], &user) || !adminStatusID(user) || !adminStatusValue(fields["reason"], &reason) || !adminStatusReason(reason) {
		return input, empty, identityhttp.DecodeError{}
	}
	proof, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, empty, err
	}
	input = AdminUserAnonymizeInput{TenantID: facts.TenantID(), Bearer: bearer, CSRF: proof, IdempotencyKey: key,
		UserID: identity.UserID(user), Reason: identity.PolicyReason(reason), Network: facts.ClientIP().String()}
	if raw, present := fields["password"]; present {
		var password string
		if !adminStatusValue(raw, &password) {
			return AdminUserAnonymizeInput{}, empty, identityhttp.DecodeError{}
		}
		// The secret's own refusal, of an empty or over-1-MiB password, is
		// the only one; a device refusal below destroys the built secret.
		bytes := []byte(password)
		secret, err := primitive.NewSecret(bytes)
		clear(bytes)
		if err != nil {
			return AdminUserAnonymizeInput{}, empty, identityhttp.DecodeError{}
		}
		deviceCookie, _, err := h.decoder.CookieBearer(r, "__Host-identity_device", identityhttp.HeaderRequired)
		if err != nil {
			secret.Destroy()
			return AdminUserAnonymizeInput{}, empty, err
		}
		device, err := h.devices.Resolve(r.Context(), h.now(), facts.TenantID(), facts.Origin(), deviceCookie.Token())
		if err != nil {
			secret.Destroy()
			return AdminUserAnonymizeInput{}, empty, identityhttp.DecodeError{}
		}
		input.Device, input.Password = device.DeviceID(), secret
	}
	return input, facts, nil
}
