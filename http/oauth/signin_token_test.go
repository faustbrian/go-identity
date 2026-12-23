package oauthhttp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

var (
	signinTokenState = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	signinTokenNonce = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("n", 32)))
)

// This double stops at the native completion boundary; native integration
// proves token verification, one-use state and durable session effects.
type signinTokenOwner struct {
	result oauth.SigninCallbackResult
	err    error
	calls  int
	last   oauth.SigninTokenRequest
	token  string
}

func (o *signinTokenOwner) SigninToken(ctx context.Context, r oauth.SigninTokenRequest) (oauth.SigninCallbackResult, error) {
	o.calls++
	o.last, o.token = r, string(r.Credential.IDToken)
	if _, ok := ctx.Deadline(); !ok {
		return oauth.SigninCallbackResult{}, errors.New("unbounded completion")
	}
	return o.result, o.err
}

func signinTokenFixture(t *testing.T) (oauthhttp.SigninTokenConfig, oauthhttp.Config, *signinCallbackProbe, *signinTokenOwner, *http.Request) {
	t.Helper()
	c, _, source, owner, r, _ := signinTokenRateFixture(t)
	return c.SigninTokenConfig, c.callback, source, owner, r
}

type signinTokenFixtureConfig struct {
	oauthhttp.SigninTokenConfig
	callback oauthhttp.Config
}

// signinTokenRateFixture also exposes the shared rate backend so admission
// order can be observed.
func signinTokenRateFixture(t *testing.T) (signinTokenFixtureConfig, func() int, *signinCallbackProbe, *signinTokenOwner, *http.Request, oauthhttp.SigninStartConfig) {
	t.Helper()
	c, _, source, _, callback, _ := sharedCallbackFixture(t, "identity.oauth.signin-start")
	start, _, backend, _, _ := signinStartFixture(t)
	c.Rate = start.Rate
	owner := &signinTokenOwner{}
	config := oauthhttp.SigninTokenConfig{Network: c.Network, Provider: c.Provider, Source: source, Complete: owner, Rate: c.Rate, Cookie: c.Cookie, FlowCookie: c.Signin.FlowCookie, Device: c.Signin.Device, CSRFCookie: c.Signin.CSRFCookie, Origin: c.Origin, CallbackAllowlist: c.CallbackAllowlist, Audience: c.Signin.Audience, Now: c.Now, MaximumDuration: c.MaximumDuration}
	body := `{"state":"` + signinTokenState + `","idToken":"header.payload.signature","audience":"com.example.ios"}`
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://app.example/v1/oauth/signin-token", strings.NewReader(body))
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "signin-token-key")
	for _, cookie := range callback.Cookies() {
		if cookie.Name != "__Host-identity_session" {
			r.AddCookie(cookie)
		}
	}
	start.TokenMode = true
	return signinTokenFixtureConfig{config, c}, func() int { return len(backend.requests) }, source, owner, r, start
}

func serveSigninToken(t *testing.T, c oauthhttp.SigninTokenConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := oauthhttp.NewSigninTokenHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSigninTokenDeliversFreshCommitOnce(t *testing.T) {
	c, callbackConfig, source, owner, r := signinTokenFixture(t)
	result, _, _ := signinDeliveryResult(t, callbackConfig, session.BrowserSession)
	owner.result = result
	w := serveSigninToken(t, c, r)
	if w.Code != http.StatusOK || owner.calls != 1 || source.sources != 1 || strings.TrimSpace(w.Body.String()) != `{"status":"signed_in"}` {
		t.Fatal("fresh token signin was not delivered", w.Code, w.Body.String())
	}
	got := owner.last
	if got.State != signinTokenState || owner.token != "header.payload.signature" || got.Credential.Audience != "com.example.ios" || got.Provider != "configured" || got.TenantID != "tenant" || got.Origin != "https://app.example" || got.Network != "192.0.2.1" || got.FlowCookie.Token() != strings.Repeat("B", 42)+"A" {
		t.Fatal("signin-token lost its original request scope")
	}
	if !source.last.Callback.Token() || source.last.Callback.Denied() {
		t.Fatal("rate attribution did not use the token callback variant")
	}
	if len(got.Credential.IDToken) != 0 && string(got.Credential.IDToken) == owner.token {
		t.Fatal("transport retained the presented ID token after the request")
	}
	if len(w.Result().Cookies()) != 2 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Location") != "" {
		t.Fatal("signin-token did not emit exactly the session and synchronizer cookies")
	}
	w = serveSigninToken(t, c, r.Clone(t.Context()))
	requireNoSigninCredentials(t, w)
	if w.Code == http.StatusOK {
		t.Fatal("consumed native result delivered again")
	}
}

func TestSigninTokenWithholdsNondeliverableResults(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"consumed transaction", identity.ForbiddenError{}, http.StatusForbidden, "denied"},
		{"unclassified native error", &oauth.Error{}, http.StatusServiceUnavailable, "unavailable"},
		{"unknown outcome", identityhttp.ErrUnavailable, http.StatusServiceUnavailable, "unavailable"},
		{"invalid", identity.InvalidInputError{Field: "oauth_signin_token"}, http.StatusBadRequest, "invalid_request"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, _, _, owner, r := signinTokenFixture(t)
			owner.err = test.err
			w := serveSigninToken(t, c, r)
			requireNoSigninCredentials(t, w)
			var body struct{ Error string }
			if w.Code != test.status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != test.code {
				t.Fatal("unexpected refusal projection", w.Code, w.Body.String())
			}
		})
	}
	c, callbackConfig, _, owner, r := signinTokenFixture(t)
	result, _, _ := signinDeliveryResult(t, callbackConfig, session.BrowserSession)
	result.Session.Replayed = true
	owner.result = result
	w := serveSigninToken(t, c, r)
	requireNoSigninCredentials(t, w)
	if w.Code == http.StatusOK {
		t.Fatal("replay carrying fresh credentials was projected")
	}
	// The same key and token replay a committed signin without credentials.
	c, callbackConfig, _, owner, r = signinTokenFixture(t)
	result, _, _ = signinDeliveryResult(t, callbackConfig, session.BrowserSession)
	result.Session.Replayed, result.Session.Token, result.CSRFToken = true, session.Token{}, session.CSRFToken{}
	owner.result = result
	w = serveSigninToken(t, c, r)
	requireNoSigninCredentials(t, w)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"status":"signed_in","replayed":true}` || owner.last.IdempotencyKey == (identity.IdempotencyKey{}) {
		t.Fatal("same-key replay was not a credential-free signed_in replay", w.Code, w.Body.String())
	}
}

func TestSigninTokenRejectsUnsupportedRequestsBeforeNativeWork(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"other origin":            func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		"missing origin":          func(r *http.Request) { r.Header.Del("Origin") },
		"missing idempotency key": func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"csrf header":             func(r *http.Request) { r.Header.Set("X-CSRF-Token", "token") },
		"query":                   func(r *http.Request) { r.URL.RawQuery = "state=x"; r.RequestURI = r.URL.RequestURI() },
		"missing flow": func(r *http.Request) {
			cookies := r.Cookies()
			r.Header.Del("Cookie")
			for _, cookie := range cookies {
				if cookie.Name != "__Host-identity_flow" {
					r.AddCookie(cookie)
				}
			}
		},
		"get": func(r *http.Request) { r.Method = http.MethodGet },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, source, owner, r := signinTokenFixture(t)
			change(r)
			w := serveSigninToken(t, c, r)
			requireNoSigninCredentials(t, w)
			if w.Code == http.StatusOK || owner.calls != 0 || source.sources != 0 {
				t.Fatal("unsupported signin-token request reached native work", w.Code)
			}
		})
	}
	for name, body := range map[string]string{
		"caller nonce":   `{"state":"` + signinTokenState + `","idToken":"t","audience":"a","nonce":"` + signinTokenNonce + `"}`,
		"missing state":  `{"idToken":"t","audience":"a"}`,
		"short state":    `{"state":"` + signinTokenState[:42] + `","idToken":"t","audience":"a"}`,
		"empty token":    `{"state":"` + signinTokenState + `","idToken":"","audience":"a"}`,
		"numeric token":  `{"state":"` + signinTokenState + `","idToken":1,"audience":"a"}`,
		"escaped token":  `{"state":"` + signinTokenState + `","idToken":"a\\u002eb","audience":"a"}`,
		"oversize token": `{"state":"` + signinTokenState + `","idToken":"` + strings.Repeat("t", 16385) + `","audience":"a"}`,
		"null audience":  `{"state":"` + signinTokenState + `","idToken":"t","audience":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			c, _, source, owner, r := signinTokenFixture(t)
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, r.URL.String(), strings.NewReader(body))
			request.RequestURI, request.RemoteAddr, request.Header = r.RequestURI, r.RemoteAddr, r.Header.Clone()
			w := serveSigninToken(t, c, request)
			// The oversize body is refused by the transport body limit itself.
			if (w.Code != http.StatusBadRequest && name != "oversize token") || w.Code == http.StatusOK || owner.calls != 0 || source.sources != 0 {
				t.Fatal("malformed signin-token body reached native work", w.Code)
			}
		})
	}
}

func TestSigninTokenRejectsIncompleteComposition(t *testing.T) {
	for name, change := range map[string]func(*oauthhttp.SigninTokenConfig){
		"missing source":   func(c *oauthhttp.SigninTokenConfig) { c.Source = nil },
		"missing complete": func(c *oauthhttp.SigninTokenConfig) { c.Complete = nil },
		"missing audience": func(c *oauthhttp.SigninTokenConfig) { c.Audience = "" },
		"google accounts": func(c *oauthhttp.SigninTokenConfig) {
			c.Provider.GoogleAccounts, c.Provider.Issuer = true, "https://accounts.google.com"
		},
		"nonce optional":  func(c *oauthhttp.SigninTokenConfig) { c.Provider.NonceRequired = false },
		"other redirect":  func(c *oauthhttp.SigninTokenConfig) { c.Provider.RedirectURI = "https://app.example/other" },
		"no callbacks":    func(c *oauthhttp.SigninTokenConfig) { c.CallbackAllowlist = nil },
		"unbounded":       func(c *oauthhttp.SigninTokenConfig) { c.MaximumDuration = time.Minute },
		"missing clock":   func(c *oauthhttp.SigninTokenConfig) { c.Now = nil },
		"same csrf name":  func(c *oauthhttp.SigninTokenConfig) { c.CSRFCookie = mustCSRFCookie(t, "__Host-identity_flow") },
		"lax flow absent": func(c *oauthhttp.SigninTokenConfig) { c.FlowCookie = c.Cookie },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _, _ := signinTokenFixture(t)
			change(&c)
			if _, err := oauthhttp.NewSigninTokenHandler(c); err == nil {
				t.Fatal("incomplete signin-token composition accepted")
			}
		})
	}
}

func TestSigninStartTokenModeReturnsStateAndNonce(t *testing.T) {
	c, p, _, cookie, _ := signinStartFixture(t)
	body := strings.TrimSuffix(signinStartBody, "}") + `,"mode":"token"}`
	if w := serveSigninStart(t, c, signinStartRequest(body, cookie)); w.Code != http.StatusBadRequest || p.calls != 0 {
		t.Fatal("token mode accepted without opt-in", w.Code)
	}
	c.TokenMode = true
	p.result = oauth.SigninStartResult{State: signinTokenState, Nonce: signinTokenNonce, TransactionID: p.result.TransactionID, ExpiresAt: p.result.ExpiresAt}
	w := serveSigninStart(t, c, signinStartRequest(body, cookie))
	var out map[string]string
	if w.Code != http.StatusOK || p.calls != 1 || !p.last.TokenMode || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != 4 || out["state"] != signinTokenState || out["nonce"] != signinTokenNonce || out["transactionID"] == "" || out["expiresAt"] == "" {
		t.Fatal("token-mode start did not project state and nonce", w.Code, w.Body.String())
	}
	withRemember := strings.TrimSuffix(signinStartBody, "}") + `,"remember":true,"mode":"token"}`
	if w := serveSigninStart(t, c, signinStartRequest(withRemember, cookie)); w.Code != http.StatusOK || !p.last.TokenMode {
		t.Fatal("token mode with remember refused", w.Code)
	}
	if w := serveSigninStart(t, c, signinStartRequest(signinStartBody, cookie)); w.Code != http.StatusServiceUnavailable || p.last.TokenMode {
		t.Fatal("redirect start projected a token-mode result", w.Code)
	}
	for _, mode := range []string{`"redirect"`, `"TOKEN"`, `null`, `true`} {
		bad := strings.TrimSuffix(signinStartBody, "}") + `,"mode":` + mode + `}`
		calls := p.calls
		if w := serveSigninStart(t, c, signinStartRequest(bad, cookie)); w.Code != http.StatusBadRequest || p.calls != calls {
			t.Fatal("unsupported start mode accepted", mode, w.Code)
		}
	}
	for name, result := range map[string]oauth.SigninStartResult{
		"redirect in token mode": {RedirectURI: url.URL{Scheme: "https", Host: "issuer.example"}, State: signinTokenState, Nonce: signinTokenNonce, TransactionID: p.result.TransactionID, ExpiresAt: p.result.ExpiresAt},
		"short nonce":            {State: signinTokenState, Nonce: signinTokenNonce[:42], TransactionID: p.result.TransactionID, ExpiresAt: p.result.ExpiresAt},
		"same state and nonce":   {State: signinTokenState, Nonce: signinTokenState, TransactionID: p.result.TransactionID, ExpiresAt: p.result.ExpiresAt},
		"expired":                {State: signinTokenState, Nonce: signinTokenNonce, TransactionID: p.result.TransactionID, ExpiresAt: c.Now()},
	} {
		t.Run(name, func(t *testing.T) {
			p.result = result
			if w := serveSigninStart(t, c, signinStartRequest(body, cookie)); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), signinTokenState) {
				t.Fatal("malformed token-mode result projected", w.Code)
			}
		})
	}
}

func mustCSRFCookie(t *testing.T, name string) session.CSRFCookiePolicy {
	t.Helper()
	policy, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: name, SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

type failingSigninSource struct{ calls int }

func (s *failingSigninSource) SigninCallbackRateSource(context.Context, oauth.SigninCallbackRequest) (oauth.CallbackRateContext, error) {
	s.calls++
	return oauth.CallbackRateContext{}, identity.ForbiddenError{}
}

func TestSigninTokenAdmissionOrder(t *testing.T) {
	t.Run("provider budget exhausted never reaches source", func(t *testing.T) {
		c, requests, source, owner, r, _ := signinTokenRateFixture(t)
		resolver, err := identityhttp.NewNetworkResolver(c.Network)
		if err != nil {
			t.Fatal(err)
		}
		facts, err := resolver.Resolve(r)
		if err != nil {
			t.Fatal(err)
		}
		for range 30 {
			if admitted, err := c.Rate.AdmitProviderIP(t.Context(), facts, "identity.oauth.signin-token", c.Provider.ID); err != nil || !admitted.Allowed {
				t.Fatal("could not fill the provider/IP budget", err)
			}
		}
		before := requests()
		w := serveSigninToken(t, c.SigninTokenConfig, r)
		requireNoSigninCredentials(t, w)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || source.sources != 0 || owner.calls != 0 || requests() != before+1 {
			t.Fatal("provider/IP denial crossed into native attribution", w.Code)
		}
	})
	t.Run("source refusal skips transaction admission", func(t *testing.T) {
		c, requests, _, owner, r, _ := signinTokenRateFixture(t)
		failing := &failingSigninSource{}
		c.Source = failing
		w := serveSigninToken(t, c.SigninTokenConfig, r)
		requireNoSigninCredentials(t, w)
		if w.Code != http.StatusForbidden || failing.calls != 1 || owner.calls != 0 || requests() != 1 {
			t.Fatal("source refusal reached per-transaction admission or completion", w.Code, requests())
		}
	})
	t.Run("admitted request debits provider and transaction once", func(t *testing.T) {
		c, requests, source, owner, r, _ := signinTokenRateFixture(t)
		owner.err = identity.ForbiddenError{}
		serveSigninToken(t, c.SigninTokenConfig, r)
		if source.sources != 1 || owner.calls != 1 || requests() != 2 {
			t.Fatal("admission order changed", requests())
		}
	})
}

func TestSigninTokenDeviceExpiryAtCompletionIsUnavailable(t *testing.T) {
	c, _, source, owner, r, _ := signinTokenRateFixture(t)
	base, calls := c.Now(), 0
	c.Now = func() time.Time {
		calls++
		if calls == 1 {
			return base
		}
		return base.Add(2 * time.Hour)
	}
	w := serveSigninToken(t, c.SigninTokenConfig, r)
	requireNoSigninCredentials(t, w)
	if w.Code != http.StatusServiceUnavailable || source.sources != 1 || owner.calls != 0 {
		t.Fatal("expired device reached completion", w.Code)
	}
}

func TestSigninTokenReplayedIsDefinite(t *testing.T) {
	c, _, _, owner, r := signinTokenFixture(t)
	owner.err = oauth.SigninTokenReplayedError{}
	w := serveSigninToken(t, c, r)
	requireNoSigninCredentials(t, w)
	var body struct{ Error string }
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != "replayed" {
		t.Fatal("replayed transaction was not a definite 409 replayed", w.Code, w.Body.String())
	}
}

func TestSigninTokenFeaturePairing(t *testing.T) {
	for name, change := range map[string]func(*oauthhttp.SigninTokenConfig, *oauthhttp.SigninStartConfig){
		"no token mode": func(_ *oauthhttp.SigninTokenConfig, s *oauthhttp.SigninStartConfig) { s.TokenMode = false },
		"no start":      nil,
		"provider":      func(c *oauthhttp.SigninTokenConfig, _ *oauthhttp.SigninStartConfig) { c.Provider.Version++ },
		"origin": func(c *oauthhttp.SigninTokenConfig, _ *oauthhttp.SigninStartConfig) {
			c.Origin = "https://other.example"
		},
		"flow cookie":   func(c *oauthhttp.SigninTokenConfig, _ *oauthhttp.SigninStartConfig) { c.FlowCookie = c.Cookie },
		"device policy": func(c *oauthhttp.SigninTokenConfig, _ *oauthhttp.SigninStartConfig) { c.Device.Lifetime = time.Minute },
		"callback options": func(c *oauthhttp.SigninTokenConfig, _ *oauthhttp.SigninStartConfig) {
			c.CallbackAllowlist = c.CallbackAllowlist[:1]
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _, _, start := signinTokenRateFixture(t)
			token := c.SigninTokenConfig
			selection := oauthhttp.FeatureConfig{SigninStart: &start, SigninToken: &token}
			if change == nil {
				selection.SigninStart = nil
			} else {
				change(&token, &start)
			}
			if _, err := oauthhttp.NewFeature(selection); err == nil {
				t.Fatal("mismatched signin-token composition accepted")
			}
		})
	}
	c, _, _, _, _, start := signinTokenRateFixture(t)
	token := c.SigninTokenConfig
	if feature, err := oauthhttp.NewFeature(oauthhttp.FeatureConfig{SigninStart: &start, SigninToken: &token}); err != nil || len(feature.Operations()) != 2 {
		t.Fatal("matching signin-token composition refused", err)
	}
}
