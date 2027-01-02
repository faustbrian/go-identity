package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const providerRefreshTestCommand = identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ")

type providerRefreshTestService struct {
	calls  int
	result ProviderRefreshResult
	err    error
	last   ProviderRefreshInput
}

func (s *providerRefreshTestService) RefreshProvider(_ context.Context, in ProviderRefreshInput) (ProviderRefreshResult, error) {
	s.calls++
	s.last = in
	return s.result, s.err
}

func providerRefreshFixture(t *testing.T) (ProviderRefreshConfig, *providerRefreshTestService, *providerAccessTokenTestFixture) {
	t.Helper()
	f := providerAccessTokenHandlerFixture(t)
	service := &providerRefreshTestService{result: ProviderRefreshResult{CommandID: providerRefreshTestCommand, BeforeVersion: 3, AfterVersion: 4, AccessExpiresAt: f.clock.now.Add(time.Hour)}}
	return ProviderRefreshConfig{Network: f.config.Network, ProviderID: "configured", Service: service, Sessions: f.config.Sessions, Rate: f.config.Rate, Cookie: f.config.Cookie, Origin: "https://app.example", PolicyRevision: 6, Now: f.clock.Now, MaximumDuration: f.config.MaximumDuration}, service, f
}

func providerRefreshRequest(body string, mutate func(*http.Request)) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://app.example/v1/account/refresh-token", strings.NewReader(body))
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	if mutate != nil {
		mutate(r)
	}
	return r
}

const providerRefreshBody = `{"accountID":"account-a","expectedTokenVersion":3}`

func serveProviderRefresh(t *testing.T, c ProviderRefreshConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	op, err := newProviderRefreshOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	if op.Record.OperationID != providerRefreshOperation || op.Wire == nil {
		t.Fatal("the refresh operation lost its identity or wire")
	}
	w := httptest.NewRecorder()
	op.Handler.ServeHTTP(w, r)
	return w
}

func providerRefreshBodyOf(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the answer was not no-store JSON", w.Body.String())
	}
	return body
}

// A fresh refresh and a provider-revoked grant are both committed version
// transitions answered with their command and versions.
func TestProviderRefreshAnswersCommittedTransitions(t *testing.T) {
	c, service, f := providerRefreshFixture(t)
	w := serveProviderRefresh(t, c, providerRefreshRequest(providerRefreshBody, nil))
	body := providerRefreshBodyOf(t, w)
	if w.Code != http.StatusOK || body["outcome"] != "refreshed" || body["commandID"] != string(providerRefreshTestCommand) || body["beforeVersion"] != float64(3) || body["afterVersion"] != float64(4) || body["accessExpiresAt"] != f.clock.now.Add(time.Hour).UTC().Format(time.RFC3339) {
		t.Fatal("the refresh was not answered", w.Code, w.Body.String())
	}
	got := service.last
	if got.TenantID != "tenant-a" || got.Account != "account-a" || got.ExpectedVersion != 3 || got.CSRFToken == (session.CSRFToken{}) || got.Origin != "https://app.example" || got.Network != "192.0.2.1" || got.Caller.Request.Subject.ID != "user-a" || got.Caller.PolicyRevision != 6 {
		t.Fatal("the native refresh lost its scope", got)
	}
	c, service, _ = providerRefreshFixture(t)
	service.result.Rejected, service.result.AccessExpiresAt = true, time.Time{}
	w = serveProviderRefresh(t, c, providerRefreshRequest(providerRefreshBody, nil))
	if body := providerRefreshBodyOf(t, w); w.Code != http.StatusOK || body["outcome"] != "revoked" || body["accessExpiresAt"] != nil {
		t.Fatal("a provider-revoked grant was not answered as revoked", w.Body.String())
	}
}

// Malformed and unauthenticated requests are refused before the refresh.
func TestProviderRefreshRefusesBeforeTheNativeCall(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		mutate func(*http.Request)
		status int
	}{
		{"get", providerRefreshBody, func(r *http.Request) { r.Method = http.MethodGet }, 400},
		{"query", providerRefreshBody, func(r *http.Request) { r.URL.RawQuery = "x=1"; r.RequestURI = r.URL.RequestURI() }, 400},
		{"foreign origin host", providerRefreshBody, func(r *http.Request) { r.Host = "other.example" }, 403},
		{"idempotency key", providerRefreshBody, func(r *http.Request) { r.Header.Set("Idempotency-Key", "k") }, 400},
		{"duplicate cookie", providerRefreshBody, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
		}, 400},
		{"no cookie", providerRefreshBody, func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"no csrf", providerRefreshBody, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"extra member", `{"accountID":"account-a","expectedTokenVersion":3,"x":1}`, nil, 400},
		{"zero version", `{"accountID":"account-a","expectedTokenVersion":0}`, nil, 400},
		{"string version", `{"accountID":"account-a","expectedTokenVersion":"3"}`, nil, 400},
		{"bad account", `{"accountID":"a b","expectedTokenVersion":3}`, nil, 400},
		{"foreign session", providerRefreshBody, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("B", 42) + "A"})
		}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service, _ := providerRefreshFixture(t)
			w := serveProviderRefresh(t, c, providerRefreshRequest(tc.body, tc.mutate))
			if w.Code != tc.status || service.calls != 0 {
				t.Fatal("the request was not refused before the refresh", w.Code, w.Body.String())
			}
		})
	}
}

// The native outcomes map to their documented answers: an unknown commit
// is 202 with its command, a result that is not the expected transition is
// unavailable, and an expired request never delivers success.
func TestProviderRefreshMapsNativeOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*providerRefreshTestService)
		status int
		code   string
	}{
		{"denied", func(s *providerRefreshTestService) { s.err = identity.ForbiddenError{} }, 403, "denied"},
		{"conflict", func(s *providerRefreshTestService) { s.err = identity.ConflictError{} }, 409, "conflict"},
		{"invalid input", func(s *providerRefreshTestService) { s.err = identity.InvalidInputError{} }, 400, "invalid_request"},
		{"transport invalid", func(s *providerRefreshTestService) { s.err = identityhttp.ErrInvalidInput }, 400, "invalid_request"},
		{"unknown commit", func(s *providerRefreshTestService) {
			s.err = identity.UnknownCommitError{CommandID: providerRefreshTestCommand}
		}, 202, "unknown"},
		{"unknown without command", func(s *providerRefreshTestService) { s.err = identity.UnknownCommitError{} }, 503, "unavailable"},
		{"outage", func(s *providerRefreshTestService) { s.err = errors.New("outage") }, 503, "unavailable"},
		{"bad command", func(s *providerRefreshTestService) { s.result.CommandID = "bad" }, 503, "unavailable"},
		{"other before version", func(s *providerRefreshTestService) { s.result.BeforeVersion = 2 }, 503, "unavailable"},
		{"skipped version", func(s *providerRefreshTestService) { s.result.AfterVersion = 5 }, 503, "unavailable"},
		{"revoked with expiry", func(s *providerRefreshTestService) { s.result.Rejected = true }, 503, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service, _ := providerRefreshFixture(t)
			tc.edit(service)
			w := serveProviderRefresh(t, c, providerRefreshRequest(providerRefreshBody, nil))
			body := providerRefreshBodyOf(t, w)
			if w.Code != tc.status || body["error"] != tc.code || service.calls != 1 {
				t.Fatal("the native outcome was not mapped", w.Code, w.Body.String())
			}
			if tc.status == 202 && body["commandID"] != string(providerRefreshTestCommand) {
				t.Fatal("the unknown outcome lost its command")
			}
		})
	}
}

// providerRefreshOutcomeError never delivers through an expired request or
// a session that stopped being current, except an unknown commit, which
// keeps its locator.
func TestProviderRefreshOutcomeError(t *testing.T) {
	unknown := identity.UnknownCommitError{CommandID: providerRefreshTestCommand}
	if err := providerRefreshOutcomeError(nil, nil, false); !errors.Is(err, identityhttp.ErrUnavailable) {
		t.Fatal("a stale session delivered", err)
	}
	if err := providerRefreshOutcomeError(nil, context.DeadlineExceeded, true); !errors.Is(err, identityhttp.ErrUnavailable) {
		t.Fatal("an expired request delivered success", err)
	}
	if _, ok := errors.AsType[identity.UnknownCommitError](providerRefreshOutcomeError(unknown, context.DeadlineExceeded, true)); !ok {
		t.Fatal("an expired request lost the unknown commit")
	}
}

// Rate denial and outage are refused before the refresh.
func TestProviderRefreshRateAdmission(t *testing.T) {
	c, _, _ := providerRefreshFixture(t)
	w := serveProviderRefresh(t, c, providerRefreshRequest(providerRefreshBody, nil))
	for i := 0; w.Code == http.StatusOK && i < 1000; i++ {
		w = serveProviderRefresh(t, c, providerRefreshRequest(providerRefreshBody, nil))
	}
	if body := providerRefreshBodyOf(t, w); w.Code != http.StatusTooManyRequests || body["error"] != "rate_limited" || w.Header().Get("Retry-After") == "" {
		t.Fatal("the provider budget was not enforced", w.Code, w.Body.String())
	}
	failing, service, f := providerRefreshFixture(t)
	f.rate.fail = true
	if w := serveProviderRefresh(t, failing, providerRefreshRequest(providerRefreshBody, nil)); w.Code != http.StatusServiceUnavailable || service.calls != 0 {
		t.Fatal("an unknown rate outcome reached the refresh", w.Code)
	}
}

// Construction refuses missing owners, an invalid provider and a cookie
// policy without a name.
func TestProviderRefreshOperationRefusesIncompleteConfiguration(t *testing.T) {
	for name, edit := range map[string]func(*ProviderRefreshConfig){
		"no sessions":  func(c *ProviderRefreshConfig) { c.Sessions = nil },
		"no rate":      func(c *ProviderRefreshConfig) { c.Rate = nil },
		"no service":   func(c *ProviderRefreshConfig) { c.Service = nil },
		"no policy":    func(c *ProviderRefreshConfig) { c.PolicyRevision = 0 },
		"no clock":     func(c *ProviderRefreshConfig) { c.Now = nil },
		"bad provider": func(c *ProviderRefreshConfig) { c.ProviderID = "a b" },
		"no cookie":    func(c *ProviderRefreshConfig) { c.Cookie = session.CookiePolicy{} },
		"no network":   func(c *ProviderRefreshConfig) { c.Network = identityhttp.NetworkConfig{} },
		"no origin":    func(c *ProviderRefreshConfig) { c.Origin = "" },
		"no duration":  func(c *ProviderRefreshConfig) { c.MaximumDuration = 0 },
	} {
		c, _, _ := providerRefreshFixture(t)
		edit(&c)
		if _, err := newProviderRefreshOperation(c); err == nil {
			t.Fatal(name, "was admitted")
		}
	}
}
