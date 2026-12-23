package oauthhttp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// These doubles stop at the native boundary; native integration proves state
// reservation, token verification and the durable account link.
type linkTokenOwner struct {
	sources, calls int
	sourceErr      error
	result         oauth.CallbackResult
	err            error
	last           oauth.LinkTokenRequest
	token          string
	sourceVariant  oauth.Callback
}

func (o *linkTokenOwner) CallbackRateSource(_ context.Context, r oauth.CallbackRequest) (oauth.CallbackRateContext, error) {
	o.sources++
	o.sourceVariant = r.Callback
	if o.sourceErr != nil {
		return oauth.CallbackRateContext{}, o.sourceErr
	}
	return oauth.CallbackRateContext{ProviderID: "configured", TransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", Lifetime: 5 * time.Minute}, nil
}

func (o *linkTokenOwner) Callback(context.Context, oauth.CallbackRequest) (oauth.CallbackResult, error) {
	return oauth.CallbackResult{}, errors.New("link-token must not use the redirect callback")
}

func (o *linkTokenOwner) LinkToken(ctx context.Context, r oauth.LinkTokenRequest) (oauth.CallbackResult, error) {
	o.calls++
	o.last, o.token = r, string(r.Credential.IDToken)
	if _, ok := ctx.Deadline(); !ok {
		return oauth.CallbackResult{}, errors.New("unbounded link")
	}
	return o.result, o.err
}

func linkedResult(t *testing.T) oauth.CallbackResult {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	receipt := identity.CommandResult{Binding: identity.CommandBinding{CommandID: id, TenantID: "tenant", UserID: "user", ActorID: "user", ActorKind: authorization.SubjectUser, OperationID: "identity.account.link-token", RecordID: "account", LinkMode: identity.AccountLinkExplicit, PolicyID: "link-policy", PolicyVersion: 1, SchemaID: "identity-account", SchemaVersion: 1, CorrelationID: string(id)},
		Outcome: identity.CommitOutcomeCommitted, User: identity.User{TenantID: "tenant", ID: "user", Status: identity.StatusActive, Version: 2}, ExpectedVersion: 1, AuditEventID: "audit-link",
		Link: &identity.AccountLinkReceipt{AccountID: "account", Mode: identity.AccountLinkExplicit, ExpectedAccountVersion: 0, ExpectedSocialLinkVersion: 1, ExpectedCredentialVersion: 1, AccountVersion: 1, SocialLinkVersion: 2, CredentialVersion: 2, AddsCredential: true}}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	callback, err := oauth.NewValidatedCallbackURL("https://app.example/complete", []string{"https://app.example/complete", "https://app.example/failed"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := oauth.NewLinkedCallbackResult(receipt, oauth.IdentityResult{ProviderID: "configured", ProviderSubject: "verified-subject", UserID: "user", AccountID: "account", RememberPolicy: remember, Outcome: "link"}, callback)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func linkTokenFixture(t *testing.T) (oauthhttp.LinkTokenConfig, oauthhttp.Config, *linkTokenOwner, func() int, *http.Request) {
	t.Helper()
	start, _, backend, _, _ := signinStartFixture(t)
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	owner := &linkTokenOwner{}
	link := oauthhttp.Config{Network: start.Network, Provider: start.Provider, Start: startProbe{}, Sessions: sessionProbe{}, Callback: owner, Rate: start.Rate, Cookie: cookie, Origin: start.Origin, CallbackAllowlist: start.CallbackAllowlist, PolicyRevision: 9, Now: start.Now, MaximumDuration: start.MaximumDuration, LinkTokenMode: true}
	config := oauthhttp.LinkTokenConfig{Network: start.Network, Provider: start.Provider, Source: owner, Complete: owner, Rate: start.Rate, Cookie: cookie, Origin: start.Origin, CallbackAllowlist: start.CallbackAllowlist, Now: start.Now, MaximumDuration: start.MaximumDuration}
	body := `{"state":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `","idToken":"header.payload.signature","audience":"com.example.ios"}`
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://app.example/v1/account/link-token", strings.NewReader(body))
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	r.Header.Set("Idempotency-Key", "link-token-key")
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	return config, link, owner, func() int { return len(backend.requests) }, r
}

func serveLinkToken(t *testing.T, c oauthhttp.LinkTokenConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := oauthhttp.NewLinkTokenHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestLinkTokenLinksThroughNativeOwner(t *testing.T) {
	c, _, owner, requests, r := linkTokenFixture(t)
	owner.result = linkedResult(t)
	w := serveLinkToken(t, c, r)
	var out map[string]string
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["status"] != "linked" || out["accountID"] != "account" || len(out) != 2 || w.Header().Get("Cache-Control") != "no-store" || len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" {
		t.Fatal("committed token link was not projected", w.Code, w.Body.String())
	}
	got := owner.last
	if owner.calls != 1 || owner.sources != 1 || requests() != 2 || got.Provider != "configured" || got.TenantID != "tenant" || got.Origin != "https://app.example" || got.Network != "192.0.2.1" || got.Session.Token() != strings.Repeat("A", 43) || got.CSRFToken == (session.CSRFToken{}) || got.IdempotencyKey == (identity.IdempotencyKey{}) || owner.token != "header.payload.signature" || got.Credential.Audience != "com.example.ios" {
		t.Fatal("link-token lost its original request scope")
	}
	if !owner.sourceVariant.Token() {
		t.Fatal("rate attribution did not use the token callback variant")
	}
}

func TestLinkTokenRefusalsAreDefinite(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"replayed", oauth.LinkTokenReplayedError{}, http.StatusConflict, "replayed"},
		{"refused", identity.ForbiddenError{}, http.StatusForbidden, "denied"},
		{"collision", identity.ConflictError{}, http.StatusConflict, "conflict"},
		{"unknown", identityhttp.ErrUnavailable, http.StatusServiceUnavailable, "unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, _, owner, _, r := linkTokenFixture(t)
			owner.err = test.err
			w := serveLinkToken(t, c, r)
			var body struct{ Error string }
			if w.Code != test.status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != test.code || len(w.Result().Cookies()) != 0 {
				t.Fatal("unexpected link-token refusal projection", w.Code, w.Body.String())
			}
		})
	}
}

func TestLinkTokenAdmissionOrderAndShape(t *testing.T) {
	t.Run("source refusal skips transaction admission", func(t *testing.T) {
		c, _, owner, requests, r := linkTokenFixture(t)
		owner.sourceErr = identity.ForbiddenError{}
		w := serveLinkToken(t, c, r)
		if w.Code != http.StatusForbidden || owner.calls != 0 || requests() != 1 {
			t.Fatal("source refusal reached transaction admission or linking", w.Code, requests())
		}
	})
	for name, change := range map[string]func(*http.Request){
		"missing csrf":            func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"other origin":            func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		"missing idempotency key": func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"no session": func(r *http.Request) {
			r.Header.Del("Cookie")
		},
		"query": func(r *http.Request) { r.URL.RawQuery = "x=1"; r.RequestURI = r.URL.RequestURI() },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, owner, _, r := linkTokenFixture(t)
			change(r)
			w := serveLinkToken(t, c, r)
			if w.Code == http.StatusOK || owner.sources != 0 || owner.calls != 0 {
				t.Fatal("unsupported link-token request reached native work", w.Code)
			}
		})
	}
}

func TestLinkTokenFeaturePairing(t *testing.T) {
	for name, change := range map[string]func(*oauthhttp.LinkTokenConfig, *oauthhttp.Config){
		"no token mode": func(_ *oauthhttp.LinkTokenConfig, l *oauthhttp.Config) { l.LinkTokenMode = false },
		"provider":      func(c *oauthhttp.LinkTokenConfig, _ *oauthhttp.Config) { c.Provider.Version++ },
		"origin":        func(c *oauthhttp.LinkTokenConfig, _ *oauthhttp.Config) { c.Origin = "https://other.example" },
		"callbacks":     func(c *oauthhttp.LinkTokenConfig, _ *oauthhttp.Config) { c.CallbackAllowlist = c.CallbackAllowlist[:1] },
	} {
		t.Run(name, func(t *testing.T) {
			c, link, _, _, _ := linkTokenFixture(t)
			change(&c, &link)
			if _, err := oauthhttp.NewFeature(oauthhttp.FeatureConfig{LinkStart: &link, LinkToken: &c}); err == nil {
				t.Fatal("mismatched link-token composition accepted")
			}
		})
	}
	c, link, _, _, _ := linkTokenFixture(t)
	if _, err := oauthhttp.NewFeature(oauthhttp.FeatureConfig{LinkToken: &c}); err == nil {
		t.Fatal("link-token mounted without link-start")
	}
	feature, err := oauthhttp.NewFeature(oauthhttp.FeatureConfig{LinkStart: &link, LinkToken: &c})
	if err != nil || len(feature.Operations()) != 2 {
		t.Fatal("matching link-token composition refused", err)
	}
}

func TestLinkStartTokenModeDecodeAndWire(t *testing.T) {
	_, link, _, _, _ := linkTokenFixture(t)
	request := func(mode string) *http.Request {
		body := `{"provider":"configured","callback":"https://app.example/complete","errorCallback":"https://app.example/failed","scopes":["openid"],"signupDisabled":true` + mode + `}`
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://app.example/v1/account/link-start", strings.NewReader(body))
		r.RequestURI = r.URL.RequestURI()
		r.RemoteAddr = "192.0.2.1:1234"
		r.Header.Set("Origin", "https://app.example")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
		r.Header.Set("Idempotency-Key", "link-start-key")
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
		return r
	}
	serve := func(c oauthhttp.Config, r *http.Request) int {
		h, err := oauthhttp.NewLinkStartHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for _, mode := range []string{`,"mode":null`, `,"mode":"redirect"`, `,"mode":"TOKEN"`, `,"mode":true`} {
		if code := serve(link, request(mode)); code != http.StatusBadRequest {
			t.Fatal("unsupported link-start mode accepted", mode, code)
		}
	}
	// A decoded token mode proceeds to session authentication, which this
	// probe makes unavailable; without the opt-in the mode is refused.
	if code := serve(link, request(`,"mode":"token"`)); code == http.StatusBadRequest {
		t.Fatal("opted-in token mode refused at decode")
	}
	link.LinkTokenMode = false
	if code := serve(link, request(`,"mode":"token"`)); code != http.StatusBadRequest {
		t.Fatal("token mode accepted without opt-in", code)
	}
	link.LinkTokenMode = true
	c, _, _, _, _ := linkTokenFixture(t)
	feature, err := oauthhttp.NewFeature(oauthhttp.FeatureConfig{LinkStart: &link, LinkToken: &c})
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range feature.Operations() {
		if op.Record.OperationID != "identity.account.link-start" {
			continue
		}
		wire := string(op.Wire.Definition)
		if !strings.Contains(wire, `"mode":{"const":"token"`) || !strings.Contains(wire, `"oneOf"`) || !strings.Contains(wire, `"nonce"`) {
			t.Fatal("link-start wire lacks the token mode and its response")
		}
	}
}
