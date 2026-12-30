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

const localePreferencePath = "/v1/i18n/preference"
const localePreferenceGetOperation = "identity.i18n.get"
const localePreferenceSetOperation = "identity.i18n.set"
const localePreferenceMaximumBytes = 1024

// LocalePreferenceGetInput borrows the selected native original ordinary-session
// credential for one read. It grants no authority and must not be retained.
type LocalePreferenceGetInput struct {
	Bearer authentication.BearerCredential
}

func (LocalePreferenceGetInput) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sessionhttp.LocalePreferenceGetInput(redacted)")
}
func (LocalePreferenceGetInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (LocalePreferenceGetInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LocalePreferenceSetInput borrows original session and synchronizer custody
// plus one exact optimistic preference intent. CommandID is the canonical
// nonzero 128-bit Idempotency-Key; preserve it and every field across retries.
// The trusted NetworkFacts, not this input or caller JSON, supply tenant scope.
type LocalePreferenceSetInput struct {
	Bearer          authentication.BearerCredential
	CSRF            session.CSRFToken
	CommandID       identity.CommandID
	Locale          string
	NoticeVersion   uint64
	ExpectedVersion uint64
}

func (LocalePreferenceSetInput) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "sessionhttp.LocalePreferenceSetInput(redacted)")
}
func (LocalePreferenceSetInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (LocalePreferenceSetInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LocalePreferenceResult is only the persisted preference, never a negotiated
// fallback or session projection. Any error invalidates the entire result.
// Decimal strings preserve every uint64 version for JSON consumers.
type LocalePreferenceResult struct {
	Locale        string `json:"locale"`
	NoticeVersion uint64 `json:"noticeVersion,string"`
	Version       uint64 `json:"version,string"`
}

// LocalePreferenceGetNative owns fresh primary authentication for its selected
// original ordinary-session profile, exact native-derived subject authorization,
// shared operation rate admission, and the authoritative persisted read. Calls
// are synchronous, concurrent-safe, bounded by context and never retained.
// Absence must not become a default.
type LocalePreferenceGetNative interface {
	GetLocalePreference(context.Context, identityhttp.NetworkFacts, LocalePreferenceGetInput) (LocalePreferenceResult, error)
}

// LocalePreferenceSetNative additionally owns current stored-session CSRF,
// supported canonical locale and notice policy, optimistic version and durable
// same-command reconciliation. It never automatically retries. Only a genuine
// committed projection may succeed; an uncertain commit is OutcomeUnknownError.
type LocalePreferenceSetNative interface {
	SetLocalePreference(context.Context, identityhttp.NetworkFacts, LocalePreferenceSetInput) (LocalePreferenceResult, error)
}

// LocalePreferenceGetConfig separately selects the detached read operation.
// Network is copied; Native is a borrowed concurrent owner that outlives calls.
// MaximumDuration is 1ms..30s and never extends an inbound deadline.
type LocalePreferenceGetConfig struct {
	Network            identityhttp.NetworkConfig
	OriginalCookieName string
	Native             LocalePreferenceGetNative
	MaximumDuration    time.Duration
}

// LocalePreferenceSetConfig separately selects the detached mutation. An exact
// configured HTTPS Origin, original __Host- cookie, X-CSRF-Token and canonical
// Idempotency-Key are mandatory. Native owns synchronizer lifetime; this
// transport does not add an independent token-age policy.
type LocalePreferenceSetConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             LocalePreferenceSetNative
	MaximumDuration    time.Duration
}

// NewLocalePreferenceGetOperation builds GET /v1/i18n/preference without IO or
// mounting. Query, body, alternate credentials, idempotency and CSRF deny before
// native work. No response issues cookies or infers an absent preference.
func NewLocalePreferenceGetOperation(c LocalePreferenceGetConfig) (identityhttp.OperationDescriptor, error) {
	if adminStatusMissing(c.Native) || !validAuditReadCookieName(c.OriginalCookieName) || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	network, decoder, err := localePreferenceDecoders(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h := localePreferenceGetHandler{network: network, decoder: decoder, cookie: c.OriginalCookieName, native: c.Native, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/i18n", OperationID: localePreferenceGetOperation, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: localePreferenceMaximumBytes})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = localePreferenceWire(c.OriginalCookieName, false)
	return op, nil
}

// NewLocalePreferenceSetOperation builds PUT /v1/i18n/preference without IO or
// mounting. Strict bounded JSON contains only locale, noticeVersion and
// expectedVersion. No caller-supplied tenant/subject, fallback or automatic
// retry exists. Reconcile uncertainty using the unchanged original request.
func NewLocalePreferenceSetOperation(c LocalePreferenceSetConfig) (identityhttp.OperationDescriptor, error) {
	if adminStatusMissing(c.Native) || !validAuditReadCookieName(c.OriginalCookieName) || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	network, decoder, err := localePreferenceDecoders(c.Network)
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
	h := localePreferenceSetHandler{network: network, decoder: decoder, origin: origins, csrf: csrf, cookie: c.OriginalCookieName, native: c.Native, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/i18n", OperationID: localePreferenceSetOperation, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: localePreferenceMaximumBytes})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = localePreferenceWire(c.OriginalCookieName, true)
	return op, nil
}

func localePreferenceDecoders(c identityhttp.NetworkConfig) (*identityhttp.NetworkResolver, *identityhttp.RequestDecoder, error) {
	network, err := identityhttp.NewNetworkResolver(c)
	if err != nil {
		return nil, nil, err
	}
	limits := c.Limits
	// This finite three-field JSON intent needs no large inherited upload limit.
	if limits.MaximumBodyBytes > localePreferenceMaximumBytes {
		limits.MaximumBodyBytes = localePreferenceMaximumBytes
	}
	if limits.MaximumDecodedBytes > localePreferenceMaximumBytes {
		limits.MaximumDecodedBytes = localePreferenceMaximumBytes
	}
	decoder, err := identityhttp.NewRequestDecoder(limits)
	return network, decoder, err
}

type localePreferenceGetHandler struct {
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	cookie   string
	native   LocalePreferenceGetNative
	duration time.Duration
}

func (h localePreferenceGetHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !localePreferenceRoute(w, r, http.MethodGet) {
		return
	}
	if !validAuditReadEnvelope(r, h.cookie) || !localePreferenceEnvelope(r, h.cookie, false) {
		writeLocalePreferenceError(w, 400, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	facts, bearer, err := resolveAuditReadCredential(r.WithContext(ctx), h.network, h.decoder, h.cookie)
	if err != nil {
		status, code := adminStatusError(err)
		writeLocalePreferenceError(w, status, code)
		return
	}
	result, err := h.native.GetLocalePreference(ctx, facts, LocalePreferenceGetInput{Bearer: bearer})
	if ctx.Err() != nil {
		writeLocalePreferenceError(w, 503, "unavailable")
		return
	}
	if err != nil {
		writeLocalePreferenceNativeError(w, err, false)
		return
	}
	if !validLocalePreferenceResult(result) {
		writeLocalePreferenceError(w, 503, "unavailable")
		return
	}
	body, _ := json.Marshal(result)
	response(w, 200, string(body))
}

type localePreferenceSetHandler struct {
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	origin   *identityhttp.OriginGuard
	csrf     *identityhttp.CSRFDecoder
	cookie   string
	native   LocalePreferenceSetNative
	duration time.Duration
}

func (h localePreferenceSetHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !localePreferenceRoute(w, r, http.MethodPut) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decode(r.WithContext(ctx))
	if err != nil {
		status, code := adminStatusError(err)
		writeLocalePreferenceError(w, status, code)
		return
	}
	localePreferenceDecodedStep()
	if ctx.Err() != nil {
		writeLocalePreferenceError(w, 503, "unavailable")
		return
	}
	result, err := h.native.SetLocalePreference(ctx, facts, input)
	// Cancellation after mutation admission cannot establish that no write ran.
	if ctx.Err() != nil {
		writeLocalePreferenceError(w, 503, "outcome_unknown")
		return
	}
	if err != nil {
		writeLocalePreferenceNativeError(w, err, true)
		return
	}
	if !validLocalePreferenceResult(result) || result.Locale != input.Locale || result.NoticeVersion != input.NoticeVersion || result.Version != input.ExpectedVersion+1 {
		writeLocalePreferenceError(w, 503, "outcome_unknown")
		return
	}
	body, _ := json.Marshal(result)
	response(w, 200, string(body))
}

func (h localePreferenceSetHandler) decode(r *http.Request) (LocalePreferenceSetInput, identityhttp.NetworkFacts, error) {
	var input LocalePreferenceSetInput
	var empty identityhttp.NetworkFacts
	if !localePreferenceEnvelope(r, h.cookie, true) {
		return input, empty, identityhttp.DecodeError{}
	}
	// The shared decoder establishes singleton header/channel custody before
	// parsing its unchanged bytes as the native durable command identifier.
	if _, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired); err != nil {
		return input, empty, err
	}
	var originalKey string
	for name, values := range r.Header {
		if strings.EqualFold(name, "Idempotency-Key") {
			originalKey = values[0] // The shared decoder proved this exact singleton.
		}
	}
	command, err := identity.ParseCommandID(originalKey)
	if err != nil {
		return input, empty, identityhttp.DecodeError{}
	}
	facts, bearer, err := resolveAuditReadCredential(r, h.network, h.decoder, h.cookie)
	if err != nil {
		return input, empty, err
	}
	if _, err := h.origin.CheckBound(r, identityhttp.Origin(facts.Origin())); err != nil {
		return input, empty, err
	}
	proof, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, empty, err
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return input, empty, err
	}
	var locale string
	if len(fields) != 3 || !adminStatusValue(fields["locale"], &locale) || !localePreferenceSafeLocale(locale) {
		return input, empty, identityhttp.DecodeError{}
	}
	notice, noticeOK := localePreferenceVersion(fields["noticeVersion"])
	expected, expectedOK := localePreferenceVersion(fields["expectedVersion"])
	if !noticeOK || notice == 0 || !expectedOK || expected == ^uint64(0) {
		return input, empty, identityhttp.DecodeError{}
	}
	return LocalePreferenceSetInput{Bearer: bearer, CSRF: proof, CommandID: command, Locale: locale, NoticeVersion: notice, ExpectedVersion: expected}, facts, nil
}

// localePreferenceDecodedStep runs just after a write decodes and before the
// request's context is checked again. It does nothing in production; tests
// replace it to end the request inside that window.
var localePreferenceDecodedStep = func() {}

func localePreferenceRoute(w http.ResponseWriter, r *http.Request, method string) bool {
	if r == nil || r.URL == nil {
		writeLocalePreferenceError(w, 400, "invalid_request")
		return false
	}
	if r.URL.Path != localePreferencePath || r.URL.EscapedPath() != localePreferencePath {
		writeLocalePreferenceError(w, 404, "not_found")
		return false
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeLocalePreferenceError(w, 405, "method_not_allowed")
		return false
	}
	return true
}

func localePreferenceEnvelope(r *http.Request, cookie string, mutation bool) bool {
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return false
	}
	for name := range r.Header {
		switch auditRetentionPolicyChannel(name) {
		case "authorization", "proxyauthorization", "xapikey", "xidempotencykey", "trailer":
			return false
		case "idempotencykey":
			if !mutation || !strings.EqualFold(name, "Idempotency-Key") {
				return false
			}
		case "csrftoken", "xcsrftoken":
			if !mutation || !strings.EqualFold(name, "X-CSRF-Token") {
				return false
			}
		}
	}
	for _, candidate := range r.Cookies() {
		name := auditRetentionPolicyChannel(candidate.Name)
		if name == "csrftoken" || name == "xcsrftoken" || name == "idempotencykey" || name == "xidempotencykey" ||
			name == auditRetentionPolicyChannel(cookie) && candidate.Name != cookie ||
			name == auditRetentionPolicyChannel(accountSetBrowserCookieName) || strings.HasPrefix(name, "hostidentityaccountslot") ||
			name == "hostidentityimpersonation" || name == "hostidentityimpersonationcsrf" {
			return false
		}
	}
	return true
}

func localePreferenceVersion(raw json.RawMessage) (uint64, bool) {
	var decimal string
	if json.Unmarshal(raw, &decimal) != nil || len(decimal) == 0 || len(decimal) > 20 || len(decimal) > 1 && decimal[0] == '0' {
		return 0, false
	}
	for _, digit := range decimal {
		if digit < '0' || digit > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseUint(decimal, 10, 64)
	return value, err == nil
}

func localePreferenceSafeLocale(locale string) bool {
	// i18n.Locale owns canonical BCP 47 and support policy. This transport only
	// admits its 64-byte ASCII envelope and never normalizes the caller's value.
	if len(locale) == 0 || len(locale) > 64 || locale[0] == '-' || locale[len(locale)-1] == '-' || strings.Contains(locale, "--") {
		return false
	}
	for _, char := range locale {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-') {
			return false
		}
	}
	return true
}

func validLocalePreferenceResult(result LocalePreferenceResult) bool {
	return localePreferenceSafeLocale(result.Locale) && result.NoticeVersion > 0 && result.Version > 0
}

func writeLocalePreferenceError(w http.ResponseWriter, status int, code string) {
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: code})
	response(w, status, string(body))
}

func writeLocalePreferenceNativeError(w http.ResponseWriter, err error, mutation bool) {
	var category interface {
		error
		localePreferenceCode() string
	}
	if !errors.As(err, &category) {
		code := "unavailable"
		if mutation {
			code = "outcome_unknown"
		}
		writeLocalePreferenceError(w, 503, code)
		return
	}
	code := category.localePreferenceCode()
	status := 503
	switch code {
	case "invalid_request":
		status = 400
	case "preference_absent":
		status = 404
	case "denied":
		status = 403
	case "conflict":
		status = 409
	case "rate_limited":
		var rate interface{ localePreferenceRetry() time.Duration }
		if !errors.As(err, &rate) {
			writeLocalePreferenceError(w, 503, "unavailable")
			return
		}
		retry := rate.localePreferenceRetry()
		if retry < time.Second || retry > time.Minute || retry%time.Second != 0 {
			writeLocalePreferenceError(w, 503, "unavailable")
			return
		}
		w.Header().Set("Retry-After", strconv.FormatInt(int64(retry/time.Second), 10))
		status = 429
	}
	writeLocalePreferenceError(w, status, code)
}
