package mfahttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	webauthn "github.com/faustbrian/go-webauthn"
)

const securityKeyAssertTestCommand identity.CommandID = "BQUFBQUFBQUFBQUFBQUFBQ"

// This port tests transport conservation, not WebAuthn or SQL atomicity.
type securityKeyAssertNative struct {
	rate   *otpSendRate
	calls  int
	last   mfa.SecurityKeyAssertOptionsRequest
	result mfa.SecurityKeyAssertOptionsResult
	err    error
}

func (s *securityKeyAssertNative) AssertOptions(ctx context.Context, r mfa.SecurityKeyAssertOptionsRequest) (mfa.SecurityKeyAssertOptionsResult, error) {
	s.calls++
	s.last = r
	if _, ok := ctx.Deadline(); !ok || s.rate.calls != 1 || r.Validate() != nil {
		panic("unadmitted native options")
	}
	return s.result, s.err
}

func securityKeyAssertionOptions(t *testing.T, now time.Time, command identity.CommandID, actor identity.ActorID, origin string) webauthn.AssertionOptions {
	t.Helper()
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(origin, "https://")
	protocol, err := webauthn.New(webauthn.Config{TenantID: "tenant-a", RelyingParty: webauthn.RelyingParty{ID: host, Name: "Example", Origins: []string{origin}, Version: 1}, ChallengeKey: key, MaximumDuration: time.Second}, webauthn.Dependencies{Store: securityKeyCeremonyStore{now: now}})
	if err != nil {
		t.Fatal(err)
	}
	options, err := protocol.BeginAssertion(t.Context(), webauthn.BeginAssertionRequest{Context: webauthn.CeremonyContext{CommandID: command, TenantID: "tenant-a", UserID: "user-a", ActorID: actor, CorrelationID: string(command)}, Origin: origin, UserHandle: bytes.Repeat([]byte{5}, 32), AllowedCredentials: [][]byte{{6}}})
	if err != nil {
		t.Fatal(err)
	}
	return options
}

func securityKeyAssertFixture(t *testing.T) (SecurityKeyAssertOptionsConfig, *securityKeyAssertNative, string, *http.Cookie) {
	t.Helper()
	send, _, body, device := otpSendFixture(t)
	var input map[string]any
	if err := json.Unmarshal([]byte(body), &input); err != nil {
		t.Fatal(err)
	}
	delete(input, "factorID")
	delete(input, "channel")
	wire, _ := json.Marshal(input)
	backend := &otpSendRate{}
	limiter, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: backend, Namespace: "security-key-assert-test", IdentifierKey: [32]byte{3}, Now: send.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = limiter.Close() })
	options := securityKeyAssertionOptions(t, send.Now(), securityKeyAssertTestCommand, send.ActorID, string(send.Origin))
	ceremony, _ := options.Ceremony()
	owner := &securityKeyAssertNative{rate: backend, result: mfa.SecurityKeyAssertOptionsResult{CommandID: securityKeyAssertTestCommand, Outcome: identity.CommitOutcomeCommitted, ExpiresAt: ceremony.ExpiresAt, Options: options}}
	return SecurityKeyAssertOptionsConfig{Network: send.Network, Service: owner, Rate: limiter, Origin: send.Origin, CallbackURL: send.CallbackURL, Device: send.Device, ActorID: send.ActorID, PolicyRevision: send.PolicyRevision, Now: send.Now, MaximumDuration: send.MaximumDuration}, owner, string(wire), device
}

func securityKeyAssertRequest(c SecurityKeyAssertOptionsConfig, body string, device *http.Cookie) *http.Request {
	r := otpRequest(OTPVerifyConfig{Origin: c.Origin}, body, device)
	r.URL.Path = "/v1/mfa/security-key-assert-options"
	r.RequestURI = r.URL.RequestURI()
	r.Header.Set("Idempotency-Key", "original-assert-key")
	return r
}

func serveSecurityKeyAssert(t *testing.T, c SecurityKeyAssertOptionsConfig, r *http.Request) (*httptest.ResponseRecorder, map[string]json.RawMessage) {
	t.Helper()
	h, err := NewSecurityKeyAssertOptionsHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	w.Header().Set("Set-Cookie", "injected")
	h.ServeHTTP(w, r)
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("credential or cache boundary escaped")
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal("response not JSON", w.Body.String())
	}
	return w, out
}

func TestSecurityKeyAssertOptionsHTTPRequiresNativeOwner(t *testing.T) {
	if handler, err := NewSecurityKeyAssertOptionsHandler(SecurityKeyAssertOptionsConfig{}); err == nil || handler != nil {
		t.Fatal("unconfigured assertion options acquired authority")
	}
}

func TestSecurityKeyAssertOptionsHTTPDeliversFreshOptionsOnly(t *testing.T) {
	for _, mode := range []string{"fresh", "replay", "replay-with-options", "foreign-ceremony", "foreign-actor", "expired-ceremony"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, body, device := securityKeyAssertFixture(t)
			switch mode {
			case "replay":
				owner.result.Replayed, owner.result.Options = true, webauthn.AssertionOptions{}
			case "replay-with-options":
				owner.result.Replayed = true
			case "foreign-ceremony":
				owner.result.Options = securityKeyAssertionOptions(t, c.Now(), "BgYGBgYGBgYGBgYGBgYGBg", c.ActorID, string(c.Origin))
			case "foreign-actor":
				owner.result.Options = securityKeyAssertionOptions(t, c.Now(), securityKeyAssertTestCommand, "other-actor", string(c.Origin))
			case "expired-ceremony":
				owner.result.Options = securityKeyAssertionOptions(t, c.Now().Add(-time.Hour), securityKeyAssertTestCommand, c.ActorID, string(c.Origin))
			}
			w, out := serveSecurityKeyAssert(t, c, securityKeyAssertRequest(c, body, device))
			l := owner.last
			if owner.calls != 1 || l.ContinuationID == "" || l.PreAuthID == "" || l.Cookie.Token() == "" || l.Device == "" || string(l.Caller.Request.Action) != securityKeyAssertOptionsOperation || l.Origin != string(c.Origin) || l.Callback != c.CallbackURL {
				t.Fatal("original continuation custody not conserved")
			}
			_, options := out["options"]
			switch mode {
			case "fresh":
				if w.Code != http.StatusOK || !options || string(out["commandID"]) != `"`+string(securityKeyAssertTestCommand)+`"` || string(out["replayed"]) != "false" {
					t.Fatal("fresh options not delivered", w.Code, w.Body.String())
				}
				var request struct {
					PublicKey map[string]json.RawMessage `json:"publicKey"`
				}
				if json.Unmarshal(out["options"], &request) != nil || request.PublicKey["challenge"] == nil || request.PublicKey["allowCredentials"] == nil {
					t.Fatal("options are not request options JSON")
				}
			case "replay":
				if w.Code != http.StatusOK || options || string(out["replayed"]) != "true" {
					t.Fatal("retry redelivered options or lost metadata", w.Code)
				}
			default:
				if w.Code != http.StatusConflict || options || string(out["error"]) != `"options_unavailable"` || string(out["commitOutcome"]) != `"committed"` {
					t.Fatal("undeliverable options not answered with options_unavailable", w.Code, w.Body.String())
				}
			}
		})
	}
}

func TestSecurityKeyAssertOptionsHTTPMapsOwnerOutcomes(t *testing.T) {
	id := securityKeyAssertTestCommand
	for name, tc := range map[string]struct {
		result  mfa.SecurityKeyAssertOptionsResult
		err     error
		status  int
		outcome string
	}{
		"refused":         {err: identity.ForbiddenError{}, status: 403, outcome: "none"},
		"budget spent":    {result: mfa.SecurityKeyAssertOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeNotCommitted}, err: identity.ForbiddenError{}, status: 403, outcome: "not_committed"},
		"conflict":        {result: mfa.SecurityKeyAssertOptionsResult{CommandID: id}, err: identity.ConflictError{CommandID: id}, status: 409, outcome: "conflict"},
		"in progress":     {result: mfa.SecurityKeyAssertOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeUnknown}, err: identity.InProgressError{CommandID: id, RetryAfter: time.Second}, status: 202, outcome: "in_progress"},
		"unknown":         {result: mfa.SecurityKeyAssertOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeUnknown}, err: identity.UnknownCommitError{CommandID: id}, status: 202, outcome: "unknown"},
		"replayed abort":  {result: mfa.SecurityKeyAssertOptionsResult{CommandID: id, Outcome: identity.CommitOutcomeNotCommitted, Replayed: true}, err: identity.NotCommittedError{CommandID: id}, status: 503, outcome: "not_committed"},
		"outage pre-call": {err: identity.UnavailableError{}, status: 503, outcome: "none"},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, body, device := securityKeyAssertFixture(t)
			owner.result, owner.err = tc.result, tc.err
			w, out := serveSecurityKeyAssert(t, c, securityKeyAssertRequest(c, body, device))
			if w.Code != tc.status || string(out["commitOutcome"]) != `"`+tc.outcome+`"` {
				t.Fatal("owner outcome mapped wrongly", w.Code, w.Body.String())
			}
			if _, has := out["options"]; has {
				t.Fatal("refused outcome delivered options")
			}
		})
	}
}

func TestSecurityKeyAssertOptionsHTTPRejectsHostileInputBeforeOwner(t *testing.T) {
	for _, mode := range []string{"missing-key", "origin", "authorization", "csrf-header", "missing-device", "callback", "extra-field", "factor-selection", "query", "method"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, body, device := securityKeyAssertFixture(t)
			switch mode {
			case "missing-device":
				device = nil
			case "callback":
				body = strings.Replace(body, c.CallbackURL, "https://foreign.example/cb", 1)
			case "extra-field":
				body = strings.TrimSuffix(body, "}") + `,"userID":"foreign"}`
			case "factor-selection":
				body = strings.TrimSuffix(body, "}") + `,"factorID":"AQEBAQEBAQEBAQEBAQEBAQ"}`
			}
			r := securityKeyAssertRequest(c, body, device)
			switch mode {
			case "missing-key":
				r.Header.Del("Idempotency-Key")
			case "origin":
				r.Header.Set("Origin", "https://foreign.example")
			case "authorization":
				r.Header.Set("Authorization", "Bearer forbidden")
			case "csrf-header":
				r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
			case "query":
				r.URL.RawQuery = "x=1"
			case "method":
				r.Method = http.MethodGet
			}
			h, err := NewSecurityKeyAssertOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == http.StatusOK || owner.calls != 0 {
				t.Fatal("hostile input reached the owner", mode, w.Code)
			}
		})
	}
}

func TestSecurityKeyAssertVerifyHTTPRequiresNativeOwner(t *testing.T) {
	if handler, err := NewSecurityKeyAssertVerifyHandler(SecurityKeyAssertVerifyConfig{}); err == nil || handler != nil {
		t.Fatal("unconfigured security-key verification acquired authority")
	}
}

func TestSecurityKeyAssertVerifyWireNamesTheAssertion(t *testing.T) {
	wire, err := securityKeyAssertVerifyWire(SecurityKeyAssertVerifyConfig{CallbackURL: "https://login.example.com/cb", Origin: "https://login.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var definition struct {
		OperationID string `json:"operationId"`
		RequestBody struct {
			Content map[string]struct {
				Schema struct {
					Required   []string                   `json:"required"`
					Properties map[string]json.RawMessage `json:"properties"`
				} `json:"schema"`
			} `json:"content"`
		} `json:"requestBody"`
	}
	if json.Unmarshal(wire.Definition, &definition) != nil || definition.OperationID != securityKeyAssertVerifyOperation {
		t.Fatal("verify wire operation", string(wire.Definition))
	}
	schema := definition.RequestBody.Content["application/json"].Schema
	if strings.Join(schema.Required, ",") != "commandID,preAuthID,continuationID,token,ceremonyID,credential,callbackURL" || len(schema.Properties) != len(schema.Required) {
		t.Fatal("verify wire body", schema.Required, len(schema.Properties))
	}
}
