package oauthserverbase

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// The session reader and rate backend are storage ports, not native issuance
// authority. These tests prove composed HTTP custody; native durable preparation
// and its current authority checks require the separate native consumer proof.
type sessionTokenPrepareClock struct{ now time.Time }

func (c sessionTokenPrepareClock) Now() time.Time { return c.now }

type sessionTokenPrepareSessions struct {
	observation session.SessionObservation
	calls       int
}

func (s *sessionTokenPrepareSessions) ObserveSession(_ context.Context, lookup session.SessionLookup) (session.SessionObservation, error) {
	s.calls++
	if lookup.TenantID != "tenant-a" {
		return session.SessionObservation{}, session.ErrUnauthenticated
	}
	return s.observation, nil
}

type sessionTokenPrepareRates struct {
	ratelimit.StrictBackend
	calls int
}

func (*sessionTokenPrepareRates) Name() string { return "session-token-prepare-transport" }
func (s *sessionTokenPrepareRates) AdmitAtomicStrict(_ context.Context, r ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	s.calls++
	out := ratelimit.AtomicBatchDecision{CommandID: r.CommandID, Allowed: true}
	for _, request := range r.Requests {
		out.Decisions = append(out.Decisions, ratelimit.Decision{
			Allowed: true, Remaining: request.Policy.Limit() - request.Cost,
			Limit: request.Policy.Limit(), Reset: request.Now.Add(request.Policy.Period()), Reason: ratelimit.ReasonAllowed,
		})
	}
	return out, nil
}

type sessionTokenPrepareFixture struct {
	config   SessionTokenPrepareFeatureConfig
	sessions *sessionTokenPrepareSessions
	rates    *sessionTokenPrepareRates
	browser  string
	csrf     string
}

func newSessionTokenPrepareFixture(t *testing.T) *sessionTokenPrepareFixture {
	t.Helper()
	clock := sessionTokenPrepareClock{time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)}
	f := &sessionTokenPrepareFixture{sessions: new(sessionTokenPrepareSessions), rates: new(sessionTokenPrepareRates)}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal("cannot create ephemeral browser credential", err)
	}
	f.browser, err = token.Reveal()
	if err != nil {
		t.Fatal("cannot deliver ephemeral browser credential", err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal("cannot create ephemeral synchronizer", err)
	}
	f.csrf, err = csrf.Reveal()
	if err != nil {
		t.Fatal("cannot deliver ephemeral synchronizer", err)
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(key, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	binding := func(scope string) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: scope, Version: 1}
	}
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{
		Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"),
		Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization"),
	})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{
		Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSession(session.SessionSpec{
		SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "user-a", Audience: "identity-service",
		Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest,
		IssuedAt: clock.now.Add(-time.Minute), LastActivityAt: clock.now.Add(-time.Minute),
		Authentication: session.AuthenticationMetadata{
			Kind: session.AuthenticationVerified,
			Proof: auth.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant-a", Subject: "user-a", Method: "password",
				Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity-service",
				IssuedAt: clock.now.Add(-2 * time.Minute), ExpiresAt: clock.now.Add(time.Minute)},
			ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.sessions.observation = session.SessionObservation{
		Session: record, Current: authority, Active: true, ReadStartedAt: clock.now, ValidUntil: clock.now.Add(20 * time.Second),
	}
	sessions, err := session.NewSessionService(f.sessions, session.ServiceConfig{
		Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: clock,
		MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key},
	})
	if err != nil {
		t.Fatal(err)
	}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: f.rates, Namespace: "session-token-prepare-transport", Key: [32]byte{1}, Now: clock.Now, MaximumDuration: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-selected_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	f.config = SessionTokenPrepareFeatureConfig{
		Sessions: sessions, Rate: rate, SessionCookie: cookie, Origin: "https://tenant.example", Now: clock.Now, MaximumDuration: 2 * time.Second,
		Network: identityhttp.NetworkConfig{Limits: sessionTokenWireLimits(), MaximumForwardedHops: 1,
			TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}},
		Prepare: func(context.Context, SessionTokenPrepareHTTPInput) (SessionTokenPrepareHTTPResult, error) {
			return SessionTokenPrepareHTTPResult{}, oauth.ErrAccessDenied
		},
	}
	return f
}

func (f *sessionTokenPrepareFixture) request(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/oauth-server/session-token-prepare", strings.NewReader(body))
	r.Host, r.RemoteAddr = "tenant.example", "198.51.100.7:1234"
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", string(f.config.Origin))
	r.Header.Set("X-CSRF-Token", f.csrf)
	r.Header.Set("Idempotency-Key", "original-session-token-prepare")
	r.AddCookie(&http.Cookie{Name: "__Host-selected_session", Value: f.browser})
	return r
}

func (f *sessionTokenPrepareFixture) handler(t *testing.T) http.Handler {
	t.Helper()
	feature, err := NewSessionTokenPrepareFeature(t.Context(), f.config)
	if err != nil {
		t.Fatal("cannot construct selected preparation feature", err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal("cannot compose selected preparation feature", err)
	}
	return h
}

func sessionTokenPrepareServe(t *testing.T, h http.Handler, r *http.Request, status int, fields ...string) map[string]json.RawMessage {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("preparation status = %d, want %d", w.Code, status)
	}
	if w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Location") != "" {
		t.Fatal("preparation changed cookie, redirect or cache custody")
	}
	var got map[string]json.RawMessage
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got) != len(fields) {
		t.Fatal("preparation response did not retain the closed JSON shape")
	}
	for _, field := range fields {
		if _, present := got[field]; !present {
			t.Fatal("preparation response omitted required field", field)
		}
	}
	return got
}

func sessionTokenPrepareAssertCompletion(t *testing.T, raw json.RawMessage, outcome string, replayed bool) {
	t.Helper()
	var got struct {
		Outcome   string             `json:"outcome"`
		CommandID identity.CommandID `json:"command_id"`
		Replayed  bool               `json:"replayed"`
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &got) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 3 ||
		got.Outcome != outcome || got.CommandID != sessionTokenWireCommandID || got.Replayed != replayed {
		t.Fatal("preparation changed original completion metadata")
	}
}

func TestSessionTokenPrepareHTTPFirstDeliveryAndSameKeyHistorical(t *testing.T) {
	f := newSessionTokenPrepareFixture(t)
	proofText := sessionTokenWireProof(t)
	proof, err := capability.ParseProof(proofText, capability.DefaultLimits())
	if err != nil {
		t.Fatal("cannot create syntax-only typed preparation output", err)
	}
	expectedKey, err := identity.NewIdempotencyKey([]byte("original-session-token-prepare"))
	if err != nil {
		t.Fatal(err)
	}
	expectedDigest, err := expectedKey.Digest([32]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	f.config.Prepare = func(ctx context.Context, in SessionTokenPrepareHTTPInput) (SessionTokenPrepareHTTPResult, error) {
		calls++
		if _, bounded := ctx.Deadline(); !bounded {
			t.Error("native preparation callback is unbounded")
		}
		if in.TenantID != "tenant-a" || in.ClientIP != netip.MustParseAddr("198.51.100.7") || in.Origin != f.config.Origin || in.Bearer.Token() != f.browser {
			t.Error("preparation lost configured origin or original network/browser input")
		}
		csrf, csrfErr := in.CSRF.Reveal()
		digest, keyErr := in.IdempotencyKey.Digest([32]byte{2})
		if csrfErr != nil || csrf != f.csrf || keyErr != nil || digest != expectedDigest {
			t.Error("preparation changed original synchronizer or retry key")
		}
		completion := oauth.Completion{Outcome: identity.CommitOutcomeCommitted, CommandID: sessionTokenWireCommandID, Replayed: calls > 1}
		if completion.Replayed {
			return SessionTokenPrepareHTTPResult{Completion: completion}, nil
		}
		return SessionTokenPrepareHTTPResult{Proof: proof, GrantID: sessionTokenWireGrantID, ExpiresAt: f.config.Now().Add(time.Minute), Completion: completion}, nil
	}
	h := f.handler(t)
	first := sessionTokenPrepareServe(t, h, f.request("{}"), http.StatusOK, "completion", "proof", "proof_command_id", "grant_id", "expires_at")
	sessionTokenPrepareAssertCompletion(t, first["completion"], "committed", false)
	var gotProof, command, grant string
	var expires time.Time
	if json.Unmarshal(first["proof"], &gotProof) != nil || gotProof != proofText ||
		json.Unmarshal(first["proof_command_id"], &command) != nil || command != sessionTokenWireCommandID ||
		json.Unmarshal(first["grant_id"], &grant) != nil || grant != sessionTokenWireGrantID ||
		json.Unmarshal(first["expires_at"], &expires) != nil || !expires.Equal(f.config.Now().Add(time.Minute)) {
		t.Fatal("first preparation response changed native delivery")
	}
	if err := proof.Transfer(t.Context(), func(context.Context, []byte) error {
		t.Error("HTTP did not consume transferred native proof custody")
		return nil
	}); err == nil {
		t.Fatal("native proof remained available after HTTP delivery")
	}
	historical := sessionTokenPrepareServe(t, h, f.request("{}"), http.StatusOK, "completion")
	sessionTokenPrepareAssertCompletion(t, historical["completion"], "committed", true)
	if calls != 2 || f.sessions.calls != 2 || f.rates.calls != 2 {
		t.Fatal("same-key historical preparation skipped current admission or native ownership")
	}
}

func TestSessionTokenPrepareHTTPUnknownReturnsOnlyMetadata(t *testing.T) {
	f := newSessionTokenPrepareFixture(t)
	calls := 0
	f.config.Prepare = func(context.Context, SessionTokenPrepareHTTPInput) (SessionTokenPrepareHTTPResult, error) {
		calls++
		return SessionTokenPrepareHTTPResult{Completion: oauth.Completion{
			Outcome: identity.CommitOutcomeUnknown, CommandID: sessionTokenWireCommandID,
		}}, errors.New("native preparation outcome unavailable")
	}
	got := sessionTokenPrepareServe(t, f.handler(t), f.request("{}"), http.StatusServiceUnavailable, "completion", "error")
	sessionTokenPrepareAssertCompletion(t, got["completion"], "unknown", false)
	if string(got["error"]) != `"unavailable"` || calls != 1 {
		t.Fatal("unknown preparation exposed native error or retried the callback")
	}
}

func TestSessionTokenPrepareHTTPRequiresClosedPreparationRequest(t *testing.T) {
	for _, test := range []struct {
		name   string
		body   string
		change func(*http.Request)
	}{
		{name: "body selector", body: `{"scope":"read"}`},
		{name: "missing object", body: ""},
		{name: "missing cookie", body: "{}", change: func(r *http.Request) { r.Header.Del("Cookie") }},
		{name: "missing synchronizer", body: "{}", change: func(r *http.Request) { r.Header.Del("X-CSRF-Token") }},
		{name: "missing retry key", body: "{}", change: func(r *http.Request) { r.Header.Del("Idempotency-Key") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newSessionTokenPrepareFixture(t)
			calls := 0
			f.config.Prepare = func(context.Context, SessionTokenPrepareHTTPInput) (SessionTokenPrepareHTTPResult, error) {
				calls++
				return SessionTokenPrepareHTTPResult{}, oauth.ErrAccessDenied
			}
			r := f.request(test.body)
			if test.change != nil {
				test.change(r)
			}
			w := httptest.NewRecorder()
			f.handler(t).ServeHTTP(w, r)
			if w.Code < 400 || w.Code >= 500 || calls != 0 || f.rates.calls != 0 {
				t.Fatal("incomplete preparation request reached native or rate authority")
			}
			if w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Location") != "" {
				t.Fatal("incomplete preparation request changed browser custody")
			}
		})
	}
}

func TestSessionTokenPrepareHTTPRequiresCurrentSession(t *testing.T) {
	f := newSessionTokenPrepareFixture(t)
	f.sessions.observation.Active = false
	calls := 0
	f.config.Prepare = func(context.Context, SessionTokenPrepareHTTPInput) (SessionTokenPrepareHTTPResult, error) {
		calls++
		return SessionTokenPrepareHTTPResult{}, oauth.ErrAccessDenied
	}
	got := sessionTokenPrepareServe(t, f.handler(t), f.request("{}"), http.StatusUnauthorized, "error")
	if string(got["error"]) != `"unauthenticated"` || calls != 0 || f.rates.calls != 0 || f.sessions.calls != 1 {
		t.Fatal("inactive session reached preparation authority")
	}
}
