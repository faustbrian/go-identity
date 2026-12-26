package oauthhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
	"github.com/faustbrian/go-identity/session"
)

// OneTapAssertionHTTPInput borrows the exact decoded direct assertion and
// trusted original browser facts. Complete must not retain or mutate assertion
// bytes; the transport clears its owned custody when the handler returns.
type OneTapAssertionHTTPInput struct {
	FlowID     identity.PreAuthTransactionID
	FlowCookie auth.BearerCredential
	Callback   onetap.AssertionCallback
	Network    netip.Addr
	Device     string
}

// OneTapAssertionCallbackConfig explicitly selects callback-only generic OIDC
// direct assertions. All values are trusted startup configuration, never claims
// or browser choices. Complete is the sole bounded native owner; shared rate,
// original cookie/device, synchronizer and delivery rules are OneTapCallbackConfig's.
// This selects no named driver, exchange, signup or MFA bypass; linking needs
// the explicit Link selection below.
type OneTapAssertionCallbackConfig struct {
	Network            identityhttp.NetworkConfig
	Provider           oauth.ProviderProfile
	Complete           func(context.Context, OneTapAssertionHTTPInput) (OneTapCallbackHTTPResult, error)
	Rate               *identityhttp.AuthRateLimiter
	Cookie, FlowCookie session.CookiePolicy
	Device             session.BrowserDeviceConfig
	CSRFCookie         session.CSRFCookiePolicy
	Origin             identityhttp.Origin
	TenantID           identity.TenantID
	Audience           string
	Now                func() time.Time
	MaximumDuration    time.Duration
	// Link optionally selects the signed-in explicit link callback. A request
	// that carries the Cookie session bearer must then carry its X-CSRF-Token
	// and goes to Link, which authenticates both natively and links the
	// provider identity to that session's user. It issues no session. Without
	// the session cookie, Complete serves the request unchanged.
	Link func(context.Context, OneTapAssertionHTTPInput, OneTapLinkSession) (OneTapLinkHTTPResult, error)
}

// OneTapLinkHTTPResult is the native link command's outcome. It carries no
// credential: a committed link is reported, never delivered as a session.
type OneTapLinkHTTPResult struct {
	CommandID  identity.CommandID
	Outcome    identity.CommitOutcome
	Replayed   bool
	RetryAfter time.Duration
}

func (c OneTapAssertionCallbackConfig) transport() OneTapCallbackConfig {
	return OneTapCallbackConfig{Network: c.Network, Provider: c.Provider, Rate: c.Rate, Cookie: c.Cookie, FlowCookie: c.FlowCookie, Device: c.Device, CSRFCookie: c.CSRFCookie, Origin: c.Origin, TenantID: c.TenantID, Audience: c.Audience, Now: c.Now, MaximumDuration: c.MaximumDuration}
}

// NewAssertionOneTapCallbackHandler retains the existing closed JSON callback
// wire and opaque g_csrf_token double-submit name without vendor semantics. Exact
// HTTPS origin, original flow/device and singleton CSRF precede native work.
// Only its fresh exact committed session may deliver cookies; retries/unknown
// outcomes never redeliver. The existing Google-only constructor is unchanged.
func NewAssertionOneTapCallbackHandler(c OneTapAssertionCallbackConfig) (http.Handler, error) {
	if c.Provider.GoogleAccounts || !strings.HasPrefix(c.Provider.Issuer, "https://") {
		return nil, identityhttp.ErrInvalidInput
	}
	return newOneTapCallbackHandler(c.transport(), c.Complete, c.Link)
}

// NewAssertionOneTapCallbackFeature contributes only the selected neutral
// callback operation. It enables no other OAuth or provider profile.
func NewAssertionOneTapCallbackFeature(c OneTapAssertionCallbackConfig) (identityhttp.Feature, error) {
	h, err := NewAssertionOneTapCallbackHandler(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/oauth/onetap", OperationID: "identity.oauth.onetap-callback", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = oneTapAssertionCallbackWire(c.transport())
	if c.Link != nil {
		op.Wire = wireOneTapLinkCallback(op.Wire)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/oauth/onetap", Operations: []identityhttp.OperationDescriptor{op}})
}

// Format redacts configured private runtime dependencies.
func (OneTapAssertionCallbackConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.OneTapAssertionCallbackConfig(redacted)"))
}

// MarshalJSON refuses accidental private configuration export.
func (OneTapAssertionCallbackConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses accidental private configuration export.
func (OneTapAssertionCallbackConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Format redacts original assertion and browser custody.
func (OneTapAssertionHTTPInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.OneTapAssertionHTTPInput(redacted)"))
}

// MarshalJSON refuses accidental credential export.
func (OneTapAssertionHTTPInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses accidental credential export.
func (OneTapAssertionHTTPInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// serveOneTapLink answers the signed-in link callback. A committed link,
// original or replayed, answers 200 with its command and outcome; in-progress
// and unknown answer 202 like Start. No session, CSRF or flow cookie is set.
func serveOneTapLink(w http.ResponseWriter, r *http.Request, s oneTapCallbackState, delivery *oneTapCallbackDelivery, link func(context.Context, OneTapAssertionHTTPInput, OneTapLinkSession) (OneTapLinkHTTPResult, error)) {
	out, err := link(r.Context(), s.input, *s.link)
	delivery.accepted = true
	if writeOneTapStartPending(w, out.CommandID, out.Outcome, out.RetryAfter, err) {
		return
	}
	if err != nil {
		oneTapCallbackReject(w, r, err)
		return
	}
	if out.Outcome != identity.CommitOutcomeCommitted || !validOneTapLinkCommand(out.CommandID) {
		oneTapCallbackReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	delivery.emit = func() ([]string, error) { return nil, nil }
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(struct {
		Status        string             `json:"status"`
		CommitOutcome string             `json:"commitOutcome"`
		CommandID     identity.CommandID `json:"commandID"`
	}{"linked", "committed", out.CommandID})
}

func validOneTapLinkCommand(id identity.CommandID) bool {
	parsed, err := identity.ParseCommandID(string(id))
	return err == nil && parsed == id
}

// wireOneTapLinkCallback documents the selected signed-in link mode beside the
// sign-in callback: its token header, linked result and pending answer.
func wireOneTapLinkCallback(op *identityhttp.WireOperation) *identityhttp.WireOperation {
	var definition map[string]any
	if op == nil || json.Unmarshal(op.Definition, &definition) != nil || definition == nil {
		return op
	}
	description, _ := definition["description"].(string)
	definition["description"] = description + " Signed-in link mode: a callback that also carries the original session cookie must carry its X-CSRF-Token; it links the provider identity to that session's user, answers 200 {status: linked, commitOutcome, commandID} on commit, 202 while in progress or unknown, and never sets a session, CSRF or flow cookie. Without the session cookie the token header is invalid."
	parameters, _ := definition["parameters"].([]any)
	definition["parameters"] = append(parameters, map[string]any{"name": "X-CSRF-Token", "in": "header", "required": false, "description": "Required with the session cookie (link mode); invalid without it.", "schema": map[string]any{"type": "string", "minLength": 43, "maxLength": 43}})
	if responses, ok := definition["responses"].(map[string]any); ok {
		commandID := map[string]any{"type": "string", "minLength": 22, "maxLength": 22}
		linked := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"status", "commitOutcome", "commandID"}, "properties": map[string]any{
			"status": map[string]any{"const": "linked"}, "commitOutcome": map[string]any{"const": "committed"}, "commandID": commandID}}
		if ok200, ok := responses["200"].(map[string]any); ok {
			if content, ok := ok200["content"].(map[string]any); ok {
				if media, ok := content["application/json"].(map[string]any); ok {
					media["schema"] = map[string]any{"oneOf": []any{media["schema"], linked}}
				}
			}
		}
		responses["202"] = map[string]any{"description": "Link mode only: the link command is in progress or its outcome is unknown; no cookie is set.",
			"headers": map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}},
			"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"commitOutcome"}, "properties": map[string]any{
				"commitOutcome": map[string]any{"type": "string", "enum": []string{"in_progress", "unknown"}}, "commandID": commandID}}}}}
	}
	encoded, err := json.Marshal(definition)
	if err != nil {
		return op
	}
	return &identityhttp.WireOperation{Definition: encoded, SecuritySchemes: op.SecuritySchemes}
}
