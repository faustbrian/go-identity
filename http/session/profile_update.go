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

const profileUpdateOperation = "identity.profile.update"
const profileUpdatePath = "/v1/profile/update"

// ProfileUpdateNative authenticates the original cookie on primary and owns
// same-Work original authority/session/CSRF fencing, keyed mutation and current
// output redaction. A core ProfileService or raw repository is not this seam.
type ProfileUpdateNative interface {
	ProfileUpdate(context.Context, session.ProfileUpdateRequest) (identity.ProfileUpdateResult, error)
}

// ProfileUpdateConfig independently selects the keyed browser self-profile
// mutation. Sessions and Native must select the same primary ordinary-cookie
// profile; neither may accept caches or alternate authentication channels.
type ProfileUpdateConfig struct {
	Network         identityhttp.NetworkConfig
	TrustedOrigins  []identityhttp.Origin
	Sessions        *session.SessionService
	Native          ProfileUpdateNative
	Rate            *identityhttp.SafeRateLimiter
	Cookie          session.CookiePolicy
	Now             func() time.Time
	MaximumDuration time.Duration
}

// NewProfileUpdateFeature builds only POST /v1/profile/update without I/O.
// No tenant, target, privileged lifecycle field or credential output exists.
func NewProfileUpdateFeature(c ProfileUpdateConfig) (identityhttp.Feature, error) {
	if !c.Sessions.Configured() || adminStatusMissing(c.Native) || !c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, err
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	limits := c.Network.Limits
	limits.MaximumBodyBytes = min(limits.MaximumBodyBytes, profileGetMaxBytes)
	limits.MaximumDecodedBytes = min(limits.MaximumDecodedBytes, profileGetMaxBytes)
	decoder, err := identityhttp.NewRequestDecoder(limits)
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
	h := profileUpdateHandler{config: c, network: network, decoder: decoder, origin: origin, csrf: csrf, cookie: cookie.Name}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity", OperationID: profileUpdateOperation, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: profileGetMaxBytes})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire, err = profileUpdateWire(cookie.Name)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: []identityhttp.OperationDescriptor{op}})
}

type profileUpdateHandler struct {
	config  ProfileUpdateConfig
	network *identityhttp.NetworkResolver
	decoder *identityhttp.RequestDecoder
	origin  *identityhttp.OriginGuard
	csrf    *identityhttp.CSRFDecoder
	cookie  string
}

func (h profileUpdateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != profileUpdatePath || r.URL.EscapedPath() != profileUpdatePath {
		writeProfileUpdateError(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeProfileUpdateError(w, 405, "method_not_allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.config.MaximumDuration)
	defer cancel()
	r = r.WithContext(ctx)
	input, facts, err := h.decode(r)
	if err != nil {
		h.reject(w, err)
		return
	}
	observed, err := h.config.Sessions.Get(ctx, session.GetRequest{TenantID: input.TenantID, Credential: input.Credential})
	if err != nil {
		h.reject(w, err)
		return
	}
	if observed.ValidateAt(h.config.Now()) != nil {
		writeProfileUpdateError(w, 403, "denied")
		return
	}
	b, err := observed.Session.Bindings()
	if !profileUpdateSubject(b, err) {
		writeProfileUpdateError(w, 403, "denied")
		return
	}
	rate, err := h.config.Rate.Admit(ctx, facts, profileUpdateOperation, b.UserID)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((min(rate.RetryAfter, time.Hour)+time.Second-1)/time.Second), 10))
		writeProfileUpdateError(w, 429, "rate_limited")
		return
	}
	if err != nil || !rate.Allowed {
		writeProfileUpdateError(w, 503, "unavailable")
		return
	}
	result, err := h.config.Native.ProfileUpdate(ctx, input)
	if err != nil {
		h.reject(w, err)
		return
	}
	if ctx.Err() != nil || result.CommandID != input.CommandID || result.CommitOutcome != identity.CommitOutcomeCommitted || result.InvalidationVersion != input.ExpectedVersion+1 {
		writeProfileUpdateError(w, 503, "outcome_unknown")
		return
	}
	view, err := profileGetView(identity.ProfileGetResult{User: result.User, Version: result.InvalidationVersion}, input.TenantID, b.UserID)
	if err != nil {
		writeProfileUpdateError(w, 503, "outcome_unknown")
		return
	}
	body, err := json.Marshal(struct {
		User                ProfileView `json:"user"`
		InvalidationVersion uint64      `json:"invalidationVersion,string"`
	}{view, result.InvalidationVersion})
	if err != nil || len(body) > profileGetMaxBytes {
		writeProfileUpdateError(w, 503, "outcome_unknown")
		return
	}
	writeProfileGet(w, 200, body)
}

// profileUpdateSubject reports whether a session's bindings may update their
// own profile: an anonymous session never may.
func profileUpdateSubject(b session.SessionSpec, err error) bool {
	return err == nil && b.Authentication.Kind != session.AuthenticationAnonymous
}

func (h profileUpdateHandler) decode(r *http.Request) (session.ProfileUpdateRequest, identityhttp.NetworkFacts, error) {
	var input session.ProfileUpdateRequest
	var empty identityhttp.NetworkFacts
	if !localePreferenceEnvelope(r, h.cookie, true) {
		return input, empty, identityhttp.ErrInvalidInput
	}
	if _, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired); err != nil {
		return input, empty, err
	}
	var key string
	for name, values := range r.Header {
		if strings.EqualFold(name, "Idempotency-Key") {
			key = values[0]
		}
	}
	command, err := identity.ParseCommandID(key)
	if err != nil {
		return input, empty, identityhttp.ErrInvalidInput
	}
	facts, bearer, err := resolveAuditReadCredential(r, h.network, h.decoder, h.cookie)
	if err != nil {
		return input, empty, err
	}
	if _, err = h.origin.CheckBound(r, identityhttp.Origin(facts.Origin())); err != nil {
		return input, empty, err
	}
	token, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, empty, err
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return input, empty, err
	}
	for name := range fields {
		if name != "expectedVersion" && name != "name" && name != "image" && name != "additionalFields" {
			return input, empty, identityhttp.ErrInvalidInput
		}
	}
	version, ok := localePreferenceVersion(fields["expectedVersion"])
	if !ok || version == 0 || version == ^uint64(0) {
		return input, empty, identityhttp.ErrInvalidInput
	}
	var name, image string
	if value, present := fields["name"]; present && !adminStatusValue(value, &name) {
		return input, empty, identityhttp.ErrInvalidInput
	}
	if value, present := fields["image"]; present && !adminStatusValue(value, &image) {
		return input, empty, identityhttp.ErrInvalidInput
	}
	var updates []identity.AttributeUpdate
	if raw, present := fields["additionalFields"]; present {
		var values []map[string]json.RawMessage
		if json.Unmarshal(raw, &values) != nil || len(values) > 64 || string(raw) == "null" {
			return input, empty, identityhttp.ErrInvalidInput
		}
		for _, value := range values {
			update, err := decodeProfileUpdateField(value)
			if err != nil {
				return input, empty, err
			}
			updates = append(updates, update)
		}
	}
	credentialToken, err := session.ParseToken(bearer.Token())
	if err != nil {
		return input, empty, identityhttp.ErrInvalidInput
	}
	credential, err := session.NewCredential(session.CredentialCookie, credentialToken)
	if err != nil {
		return input, empty, err
	}
	return session.ProfileUpdateRequest{TenantID: facts.TenantID(), Credential: credential, CSRF: token, CommandID: command, ExpectedVersion: version, Name: name, Image: image, AdditionalFields: updates}, facts, nil
}

func decodeProfileUpdateField(raw map[string]json.RawMessage) (identity.AttributeUpdate, error) {
	var name string
	var kind identity.AttributeKind
	if len(raw) != 3 || !adminStatusValue(raw["name"], &name) || !adminStatusValue(raw["kind"], &kind) || string(raw["value"]) == "null" {
		return identity.AttributeUpdate{}, identityhttp.ErrInvalidInput
	}
	value := identity.AttributeValue{Kind: kind, Scalar: identity.AttributeScalar{Kind: kind}}
	valid := false
	switch kind {
	case identity.AttributeString:
		valid = adminStatusValue(raw["value"], &value.Scalar.String)
	case identity.AttributeBool:
		valid = adminStatusValue(raw["value"], &value.Scalar.Bool)
	case identity.AttributeInt64:
		var decimal string
		if adminStatusValue(raw["value"], &decimal) {
			n, err := strconv.ParseInt(decimal, 10, 64)
			valid = err == nil && strconv.FormatInt(n, 10) == decimal
			value.Scalar.Int64 = n
		}
	case identity.AttributeTime:
		var timestamp string
		if adminStatusValue(raw["value"], &timestamp) {
			at, err := time.Parse(time.RFC3339Nano, timestamp)
			valid = err == nil && !at.IsZero()
			value.Scalar.Time = at.UTC()
		}
	case identity.AttributeStringList:
		var items []string
		valid = adminStatusValue(raw["value"], &items) && len(items) <= 64
		value.Scalar = identity.AttributeScalar{}
		for _, item := range items {
			value.List = append(value.List, identity.AttributeScalar{Kind: identity.AttributeString, String: item})
		}
	}
	if !valid {
		return identity.AttributeUpdate{}, identityhttp.ErrInvalidInput
	}
	return identity.AttributeUpdate{Name: name, Value: value}, nil
}

func (profileUpdateHandler) reject(w http.ResponseWriter, err error) {
	status, code := adminStatusError(err)
	if _, ok := errors.AsType[identity.UnknownCommitError](err); ok {
		status, code = 503, "outcome_unknown"
	}
	if errors.Is(err, session.ErrCSRFDenied) {
		status, code = 403, "denied"
	}
	writeProfileUpdateError(w, status, code)
}

func writeProfileUpdateError(w http.ResponseWriter, status int, code string) {
	writeProfileGet(w, status, []byte(`{"error":"`+code+`"}`))
}
