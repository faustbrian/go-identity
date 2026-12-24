package mfahttp

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

const securityKeyAssertOptionsOperation = "identity.mfa.security-key-assert-options"

// SecurityKeyAssertOptionsConfig selects security-key assertion options for
// a password-origin MFA continuation, not enrollment or primary passkey
// signin. Original network, browser, device, callback and actor policy must
// match native issuance. Service, Rate and Now are borrowed and
// concurrency-safe; MaximumDuration is 1ms..30s. Construction performs no IO.
type SecurityKeyAssertOptionsConfig struct {
	Network         identityhttp.NetworkConfig
	Service         mfa.SecurityKeyAssertionService
	Rate            *identityhttp.AuthRateLimiter
	Origin          identityhttp.Origin
	CallbackURL     string
	Device          session.BrowserDeviceConfig
	ActorID         identity.ActorID
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format redacts borrowed owners and original browser configuration.
func (SecurityKeyAssertOptionsConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfahttp.SecurityKeyAssertOptionsConfig(redacted)"))
}

// MarshalJSON rejects implicit configuration export.
func (SecurityKeyAssertOptionsConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText rejects implicit text/map-key export.
func (SecurityKeyAssertOptionsConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// LogValue emits a fixed redacted marker.
func (SecurityKeyAssertOptionsConfig) LogValue() slog.Value {
	return slog.StringValue("mfahttp.SecurityKeyAssertOptionsConfig(redacted)")
}

type securityKeyAssertState struct {
	facts   identityhttp.NetworkFacts
	request mfa.SecurityKeyAssertOptionsRequest
	device  session.BrowserDevice
	wire    string
}

func (securityKeyAssertState) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfahttp.securityKeyAssertState(redacted)"))
}

// NewSecurityKeyAssertOptionsHandler owns POST
// /v1/mfa/security-key-assert-options. Closed JSON contains the original
// preAuthID, continuationID, token and callbackURL; the flow and device
// cookies, exact Origin and exactly one Idempotency-Key are required. The
// native owner selects the account's one confirmed security key. Options go
// only to the invocation that freshly committed the command; a retry with
// the same key returns metadata. Options consume one continuation attempt
// and issue no session.
func NewSecurityKeyAssertOptionsHandler(c SecurityKeyAssertOptionsConfig) (http.Handler, error) {
	return NewSecurityKeyAssertOptionsHandlerWithMiddleware(c, nil)
}

// NewSecurityKeyAssertOptionsHandlerWithMiddleware binds hooks to the actual
// decode, rate admission and native options phases.
func NewSecurityKeyAssertOptionsHandlerWithMiddleware(c SecurityKeyAssertOptionsConfig, m []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	if enableNil(c.Service) || !c.Rate.Configured() || c.Now == nil || c.PolicyRevision == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	u, err := url.Parse(c.CallbackURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || strings.Contains(c.CallbackURL, "#") || len(c.CallbackURL) > 2048 {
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
	devices, err := session.NewBrowserDeviceCodec(c.Device)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	caller := func(tenant identity.TenantID, child string) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.ActorID)}, Action: securityKeyAssertOptionsOperation, Resource: authorization.Resource{Type: "identity.mfa-continuation", ID: authorization.ResourceID(child)}}}
	}
	if caller("configuration", "configuration").Validate() != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	reject := func(w http.ResponseWriter, _ *http.Request, err error) {
		adminMFAResetWriteFailure(w, err, nil)
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[securityKeyAssertState]{MaximumDuration: c.MaximumDuration, Middleware: m, Reject: reject,
		Decode: func(r *http.Request) (securityKeyAssertState, error) {
			var s securityKeyAssertState
			if r.URL.Path != "/v1/mfa/security-key-assert-options" || r.URL.EscapedPath() != r.URL.Path {
				return s, enableFailure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return s, enableFailure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			for name := range r.Header {
				if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Proxy-Authorization") || strings.EqualFold(name, "X-CSRF-Token") || strings.EqualFold(name, "X-MFA-Variant") {
					return s, identityhttp.ErrInvalidInput
				}
			}
			key, present, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Realm() != identityhttp.RealmTenant {
				return s, enableFailure{status: 421, code: "misdirected_request"}
			}
			if facts.Scheme() != "https" {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := origin.Check(r); err != nil {
				return s, enableFailure{status: 403, code: "origin_or_csrf_denied"}
			}
			browser, present, err := decoder.CookieBearer(r, "__Host-identity_flow", identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			deviceCookie, present, err := decoder.CookieBearer(r, "__Host-identity_device", identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			device, err := devices.Resolve(r.Context(), c.Now(), facts.TenantID(), facts.Origin(), deviceCookie.Token())
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil || len(body) != 4 {
				return s, identityhttp.ErrInvalidInput
			}
			defer func() {
				for _, raw := range body {
					clear(raw)
				}
			}()
			var flow, child, wire, callback string
			for name, dst := range map[string]*string{"preAuthID": &flow, "continuationID": &child, "token": &wire, "callbackURL": &callback} {
				raw, ok := body[name]
				if !ok || string(raw) == "null" || json.Unmarshal(raw, dst) != nil {
					return s, identityhttp.ErrInvalidInput
				}
			}
			preauth, err := identity.ParsePreAuthTransactionID(flow)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := identity.ParseCommandID(child); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if callback != c.CallbackURL || len(wire) < 32 || len(wire) > 4096 {
				return s, identityhttp.ErrInvalidInput
			}
			s.request = mfa.SecurityKeyAssertOptionsRequest{TenantID: facts.TenantID(), IdempotencyKey: key, ContinuationID: mfa.ContinuationID(child), PreAuthID: preauth, Cookie: browser, Caller: caller(facts.TenantID(), child), Origin: string(c.Origin), Callback: callback, Network: facts.ClientIP().String(), Device: device.DeviceID()}
			s.facts, s.device, s.wire = facts, device, wire
			return s, nil
		},
		Authenticate: func(r *http.Request, s securityKeyAssertState) (securityKeyAssertState, error) {
			if err := rateError(c.Rate.AdmitSecurityKeyAssertOptionsIP(r.Context(), s.facts)); err != nil {
				return s, err
			}
			proof, err := capability.ParseProof(s.wire, capability.DefaultLimits())
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.request.Proof, s.wire = proof, ""
			if s.request.Validate() != nil {
				return s, identityhttp.ErrInvalidInput
			}
			return s, nil
		},
		Admit: func(r *http.Request, s securityKeyAssertState) error {
			if r.Context().Err() != nil || !c.Now().Before(s.device.ExpiresAt()) {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s securityKeyAssertState) {
			defer func() {
				//glippy:ignore context/no-background -- proof destruction must run even after the caller is cancelled.
				_ = s.request.Proof.Transfer(context.WithoutCancel(r.Context()), func(context.Context, []byte) error { return nil })
			}()
			result, err := c.Service.AssertOptions(r.Context(), s.request)
			securityKeyWriteOutcome(w, result.CommandID, result.Outcome, err, func(out map[string]any) {
				securityKeyAssertOptionsCommitted(w, r, c, s, result, out)
			})
		},
	})
	if err != nil {
		return nil, err
	}
	return &enablePipeline{pipeline: pipeline}, nil
}

// securityKeyAssertOptionsCommitted delivers fresh options for a ceremony
// bound to this command, the continuation's user and the configured origin,
// or the terminal options_unavailable answer.
func securityKeyAssertOptionsCommitted(w http.ResponseWriter, r *http.Request, c SecurityKeyAssertOptionsConfig, s securityKeyAssertState, result mfa.SecurityKeyAssertOptionsResult, out map[string]any) {
	out["commitOutcome"] = "committed"
	if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
		adminMFAResetWriteFailure(w, securityKeyOptionsUnavailable, out)
		return
	}
	out["replayed"] = result.Replayed
	unavailable := func() {
		delete(out, "options")
		adminMFAResetWriteFailure(w, securityKeyOptionsUnavailable, out)
	}
	ceremony, has := result.Options.Ceremony()
	if result.Replayed {
		if has {
			unavailable()
			return
		}
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	intent := ceremony.Intent
	if !has || ceremony.ID != string(result.CommandID) || ceremony.ExpiresAt.IsZero() || !ceremony.ExpiresAt.Equal(result.ExpiresAt) || intent.Kind != "get" || intent.Context.CommandID != result.CommandID ||
		intent.Context.TenantID != s.facts.TenantID() || intent.Context.ActorID != c.ActorID || intent.Context.UserID == "" || len(intent.AllowedCredentials) != 1 || intent.Origin != string(c.Origin) {
		unavailable()
		return
	}
	out["expiresAt"] = ceremony.ExpiresAt.UTC()
	fresh := func() bool {
		now := c.Now()
		return now.Before(ceremony.ExpiresAt) && now.Before(s.device.ExpiresAt()) && r.Context().Err() == nil
	}
	var options []byte
	defer func() { clear(options) }()
	if !fresh() || result.Options.TransferJSON(r.Context(), func(_ context.Context, wire []byte) error {
		if len(wire) == 0 || len(wire) > 262144 || !json.Valid(wire) {
			return identityhttp.ErrUnavailable
		}
		options = slices.Clone(wire)
		return nil
	}) != nil {
		unavailable()
		return
	}
	out["options"] = json.RawMessage(options)
	data, err := json.Marshal(out)
	if err != nil || !fresh() {
		clear(data)
		unavailable()
		return
	}
	defer clear(data)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(data, '\n'))
}
