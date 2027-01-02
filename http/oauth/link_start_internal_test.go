package oauthhttp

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

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

type linkStartTestOwner struct {
	calls  int
	result oauth.LinkStartResult
	err    error
	last   oauth.LinkStartRequest
}

func (o *linkStartTestOwner) LinkStart(_ context.Context, r oauth.LinkStartRequest) (oauth.LinkStartResult, error) {
	o.calls++
	o.last = r
	return o.result, o.err
}

type linkStartTestSessions struct {
	result session.GetResult
	err    error
}

func (s linkStartTestSessions) Get(context.Context, session.GetRequest) (session.GetResult, error) {
	return s.result, s.err
}

func linkStartProfile(mode string) oauth.ProviderProfile {
	p := oauth.ProviderProfile{ID: "configured", Version: 1, Issuer: "https://issuer.example", ClientID: "client", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", RedirectURI: "https://app.example/v1/oauth/callback", ClientAuthentication: oauth.PublicClient, Scopes: []string{"openid"}, Algorithms: []string{"ES256"}, ResponseMode: "query", PKCEMethod: "S256", NonceRequired: true, StateBytes: 32, NonceBytes: 32, Timeout: time.Second, ClockSkew: time.Minute, MaxResponseBytes: 65536, MaxTokenBytes: 16384, MaxCodeBytes: 4096}
	if mode == "form_post" {
		p.ResponseMode, p.RedirectURI = "form_post", "https://app.example/v1/oauth/callback/form-post"
	}
	return p
}

// linkStartFixture is a link-start composition over the access-token
// fixture's verified session of user-a in tenant-a.
func linkStartFixture(t *testing.T, mode string) (Config, *linkStartTestOwner, *providerAccessTokenTestFixture) {
	t.Helper()
	f := providerAccessTokenHandlerFixture(t)
	redirect, err := url.Parse("https://issuer.example/authorize?state=x")
	if err != nil {
		t.Fatal(err)
	}
	owner := &linkStartTestOwner{result: oauth.LinkStartResult{RedirectURI: *redirect, TransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", ExpiresAt: f.clock.now.Add(5 * time.Minute)}}
	if mode == "form_post" {
		owner.result.FormPostCorrelation = auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	}
	c := Config{Network: f.config.Network, Provider: linkStartProfile(mode), Start: owner, Sessions: f.config.Sessions, Rate: f.config.Rate, Cookie: f.config.Cookie, Origin: "https://app.example", CallbackAllowlist: []string{"https://app.example/complete", "https://app.example/failed"}, PolicyRevision: 8, Now: f.clock.Now, MaximumDuration: time.Second}
	return c, owner, f
}

const linkStartBody = `{"provider":"configured","callback":"https://app.example/complete","errorCallback":"https://app.example/failed","scopes":["openid"],"signupDisabled":true}`

func linkStartRequest(body string, mutate func(*http.Request)) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://app.example/v1/account/link-start", strings.NewReader(body))
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
	r.Header.Set("Idempotency-Key", "link-start-key")
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	if mutate != nil {
		mutate(r)
	}
	return r
}

func serveLinkStart(t *testing.T, c Config, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := NewLinkStartHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The signed-in user starts an explicit link with a caller derived from the
// current session; the redirect and transaction are returned.
func TestLinkStartIssuesTheRedirectForTheSessionUser(t *testing.T) {
	c, owner, _ := linkStartFixture(t, "query")
	w := serveLinkStart(t, c, linkStartRequest(linkStartBody, nil))
	var out struct{ RedirectURI, TransactionID string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.RedirectURI != "https://issuer.example/authorize?state=x" || out.TransactionID != "AQEBAQEBAQEBAQEBAQEBAQ" || len(w.Result().Cookies()) != 0 {
		t.Fatal("the link start was not answered", w.Code, w.Body.String())
	}
	got := owner.last
	if owner.calls != 1 || got.TenantID != "tenant-a" || got.Provider != "configured" || got.Caller.Request.Subject.ID != "user-a" || got.Caller.PolicyRevision != 8 || got.Network != "192.0.2.1" || got.TokenMode {
		t.Fatal("the native start lost its session-derived scope", got)
	}
}

// A form_post link start sets the path-scoped frontchannel correlation, and
// a missing correlation is refused rather than returned without it.
func TestLinkStartFormPostDeliversTheCorrelation(t *testing.T) {
	c, _, _ := linkStartFixture(t, "form_post")
	w := serveLinkStart(t, c, linkStartRequest(linkStartBody, nil))
	var frontchannel *http.Cookie
	for _, cookie := range w.Result().Cookies() {
		if cookie.Path == formPostCallbackPath {
			frontchannel = cookie
		}
	}
	if w.Code != http.StatusOK || frontchannel == nil || frontchannel.Value == "" || frontchannel.SameSite != http.SameSiteNoneMode || !frontchannel.HttpOnly || !frontchannel.Secure {
		t.Fatal("the form_post start did not set its correlation", w.Code, w.Header())
	}
	c, owner, _ := linkStartFixture(t, "form_post")
	owner.result.FormPostCorrelation = auth.BearerCredential{}
	if w := serveLinkStart(t, c, linkStartRequest(linkStartBody, nil)); w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 {
		t.Fatal("a form_post start without a correlation was answered", w.Code)
	}
	c, owner, _ = linkStartFixture(t, "query")
	owner.result.FormPostCorrelation = auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	if w := serveLinkStart(t, c, linkStartRequest(linkStartBody, nil)); w.Code != http.StatusServiceUnavailable {
		t.Fatal("a query start carrying a correlation was answered", w.Code)
	}
}

// A token-mode link start answers the one-use state and nonce; a native
// result that is not a canonical token projection is refused.
func TestLinkStartTokenMode(t *testing.T) {
	c, owner, f := linkStartFixture(t, "query")
	c.LinkTokenMode = true
	state := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))
	nonce := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("n", 32)))
	owner.result = oauth.LinkStartResult{State: state, Nonce: nonce, TransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", ExpiresAt: f.clock.now.Add(5 * time.Minute)}
	body := strings.Replace(linkStartBody, `"signupDisabled":true`, `"signupDisabled":true,"mode":"token"`, 1)
	w := serveLinkStart(t, c, linkStartRequest(body, nil))
	var out struct{ State, Nonce string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.State != state || out.Nonce != nonce || !owner.last.TokenMode {
		t.Fatal("the token-mode start was not answered", w.Code, w.Body.String())
	}
	owner.result.Nonce = state
	if w := serveLinkStart(t, c, linkStartRequest(body, nil)); w.Code != http.StatusServiceUnavailable {
		t.Fatal("a non-canonical token projection was answered", w.Code)
	}
}

// Requests and sessions that cannot start a link are refused before the
// native start, with the documented status.
func TestLinkStartRefusesBeforeTheNativeStart(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		mutate func(*http.Request)
		edit   func(*Config)
		status int
	}{
		{"get", linkStartBody, func(r *http.Request) { r.Method = http.MethodGet }, nil, 400},
		{"query", linkStartBody, func(r *http.Request) { r.URL.RawQuery = "x=1"; r.RequestURI = r.URL.RequestURI() }, nil, 400},
		{"foreign host", linkStartBody, func(r *http.Request) { r.Host = "other.example" }, nil, 403},
		{"no cookie", linkStartBody, func(r *http.Request) { r.Header.Del("Cookie") }, nil, 400},
		{"malformed cookie", linkStartBody, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "short"})
		}, nil, 400},
		{"no idempotency key", linkStartBody, func(r *http.Request) { r.Header.Del("Idempotency-Key") }, nil, 400},
		{"no csrf", linkStartBody, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, nil, 403},
		{"other provider", strings.Replace(linkStartBody, `"provider":"configured"`, `"provider":"other"`, 1), nil, nil, 400},
		{"token mode not selected", strings.Replace(linkStartBody, `"signupDisabled":true`, `"signupDisabled":true,"mode":"token"`, 1), nil, nil, 400},
		{"callback not allowlisted", strings.Replace(linkStartBody, `"callback":"https://app.example/complete"`, `"callback":"https://evil.example/complete"`, 1), nil, nil, 400},
		{"error callback not allowlisted", strings.Replace(linkStartBody, `"errorCallback":"https://app.example/failed"`, `"errorCallback":"https://evil.example/failed"`, 1), nil, nil, 400},
		{"other scopes", strings.Replace(linkStartBody, `["openid"]`, `["openid","email"]`, 1), nil, nil, 400},
		{"session outage", linkStartBody, nil, func(c *Config) { c.Sessions = linkStartTestSessions{err: errors.New("outage")} }, 503},
		{"unauthenticated session", linkStartBody, nil, func(c *Config) { c.Sessions = linkStartTestSessions{} }, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, _ := linkStartFixture(t, "query")
			if tc.edit != nil {
				tc.edit(&c)
			}
			w := serveLinkStart(t, c, linkStartRequest(tc.body, tc.mutate))
			if w.Code != tc.status || owner.calls != 0 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("the request was not refused before the start", w.Code, w.Body.String())
			}
		})
	}
	c, owner, f := linkStartFixture(t, "query")
	f.rate.fail = true
	if w := serveLinkStart(t, c, linkStartRequest(linkStartBody, nil)); w.Code != http.StatusServiceUnavailable || owner.calls != 0 {
		t.Fatal("an unknown rate outcome reached the start", w.Code)
	}
}

// Native start refusals map to their documented status without a body
// beyond the error code.
func TestLinkStartMapsNativeRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"conflict", identity.ConflictError{}, 409, "conflict"},
		{"denied", identity.ProofDeniedError{}, 403, "denied"},
		{"invalid", identity.InvalidInputError{}, 400, "invalid_request"},
		{"rate limited", identityhttp.ErrRateLimited, 429, "rate_limited"},
		{"outage", errors.New("outage"), 503, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, _ := linkStartFixture(t, "query")
			owner.err = tc.err
			w := serveLinkStart(t, c, linkStartRequest(linkStartBody, nil))
			var out struct{ Error string }
			if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != tc.code {
				t.Fatal("the native refusal was not mapped", w.Code, w.Body.String())
			}
		})
	}
}

// Construction refuses an incomplete link-start or callback composition.
func TestLinkHandlersRefuseIncompleteConfiguration(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"no rate":        func(c *Config) { c.Rate = nil },
		"no duration":    func(c *Config) { c.MaximumDuration = 0 },
		"no start":       func(c *Config) { c.Start = nil },
		"no sessions":    func(c *Config) { c.Sessions = nil },
		"no policy":      func(c *Config) { c.PolicyRevision = 0 },
		"no clock":       func(c *Config) { c.Now = nil },
		"no callbacks":   func(c *Config) { c.CallbackAllowlist = nil },
		"no cookie":      func(c *Config) { c.Cookie = session.CookiePolicy{} },
		"no network":     func(c *Config) { c.Network = identityhttp.NetworkConfig{} },
		"no provider":    func(c *Config) { c.Provider.ID = "" },
		"other redirect": func(c *Config) { c.Provider.RedirectURI = "https://app.example/elsewhere" },
	} {
		c, _, _ := linkStartFixture(t, "query")
		edit(&c)
		if _, err := NewLinkStartHandler(c); err == nil {
			t.Fatal(name, "was admitted")
		}
	}
	c, _, _ := linkStartFixture(t, "query")
	if _, err := NewCallbackHandler(c); err == nil {
		t.Fatal("a callback without its owner was admitted")
	}
}
