package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

type providerInfoTestService struct {
	calls  int
	result ProviderInfoResult
	err    error
	last   ProviderInfoInput
}

func (s *providerInfoTestService) ReadProviderInfo(_ context.Context, in ProviderInfoInput) (ProviderInfoResult, error) {
	s.calls++
	s.last = in
	return s.result, s.err
}

func providerInfoFixture(t *testing.T) (ProviderInfoConfig, *providerInfoTestService, *providerAccessTokenTestFixture) {
	t.Helper()
	f := providerAccessTokenHandlerFixture(t)
	service := &providerInfoTestService{result: ProviderInfoResult{ProviderID: "configured", ProviderSubject: "provider-subject", TokenVersion: 4}}
	return ProviderInfoConfig{Network: f.config.Network, ProviderID: "configured", Service: service, Sessions: f.config.Sessions, Rate: f.config.Rate, Cookie: f.config.Cookie, PolicyRevision: 5, Now: f.clock.Now, MaximumDuration: f.config.MaximumDuration}, service, f
}

func providerInfoRequest(mutate func(*http.Request)) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://app.example/v1/account/provider-info?accountID=account-a", nil)
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	if mutate != nil {
		mutate(r)
	}
	return r
}

func serveProviderInfo(t *testing.T, c ProviderInfoConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	op, err := newProviderInfoOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	if op.Record.OperationID != providerInfoOperation || op.Wire == nil {
		t.Fatal("the provider info operation lost its identity or wire")
	}
	w := httptest.NewRecorder()
	op.Handler.ServeHTTP(w, r)
	return w
}

func providerInfoError(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct{ Error string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal("the refusal was not a JSON error", w.Body.String())
	}
	return body.Error
}

// The owner's cookie reads one stored provider profile under a caller
// derived from the session.
func TestProviderInfoServesTheOwnersProfile(t *testing.T) {
	c, service, _ := providerInfoFixture(t)
	w := serveProviderInfo(t, c, providerInfoRequest(nil))
	if w.Code != http.StatusOK || w.Body.String() != `{"providerID":"configured","providerSubject":"provider-subject","tokenVersion":4}`+"\n" && w.Body.String() != `{"providerID":"configured","providerSubject":"provider-subject","tokenVersion":4}` {
		t.Fatal("the provider profile was not served", w.Code, w.Body.String())
	}
	got := service.last
	if service.calls != 1 || got.TenantID != "tenant-a" || got.Account != "account-a" || got.Session.Token() != strings.Repeat("A", 43) || got.Caller.Request.Subject.ID != "user-a" || got.Caller.Request.Resource.ID != "account-a" || got.Caller.PolicyRevision != 5 {
		t.Fatal("the native read lost its session-derived scope", got)
	}
}

// Malformed and unauthenticated requests are refused before the native read.
func TestProviderInfoRefusesBeforeTheNativeRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
		code   string
	}{
		{"post", func(r *http.Request) { r.Method = http.MethodPost }, 400, "invalid_request"},
		{"idempotency key", func(r *http.Request) { r.Header.Set("Idempotency-Key", "k") }, 400, "invalid_request"},
		{"extra query", func(r *http.Request) { r.URL.RawQuery = "accountID=account-a&x=1"; r.RequestURI = r.URL.RequestURI() }, 400, "invalid_request"},
		{"invalid account", func(r *http.Request) { r.URL.RawQuery = "accountID=a%20b"; r.RequestURI = r.URL.RequestURI() }, 400, "invalid_request"},
		{"plain http", func(r *http.Request) { r.TLS = nil; r.URL.Scheme = "http" }, 403, "denied"},
		{"no cookie", func(r *http.Request) { r.Header.Del("Cookie") }, 403, "denied"},
		{"duplicate cookie", func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
		}, 400, "invalid_request"},
		{"malformed cookie", func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "short"})
		}, 403, "denied"},
		{"foreign session", func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("B", 42) + "A"})
		}, 403, "denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service, _ := providerInfoFixture(t)
			w := serveProviderInfo(t, c, providerInfoRequest(tc.mutate))
			if w.Code != tc.status || providerInfoError(t, w) != tc.code || service.calls != 0 {
				t.Fatal("the request was not refused before the read", w.Code, w.Body.String())
			}
		})
	}
}

// A provider/IP denial is 429 with Retry-After, an unknown outcome is
// unavailable, and neither reaches the native read.
func TestProviderInfoRateAdmission(t *testing.T) {
	c, service, _ := providerInfoFixture(t)
	w := serveProviderInfo(t, c, providerInfoRequest(nil))
	for i := 0; w.Code == http.StatusOK && i < 1000; i++ {
		w = serveProviderInfo(t, c, providerInfoRequest(nil))
	}
	if w.Code != http.StatusTooManyRequests || providerInfoError(t, w) != "rate_limited" || w.Header().Get("Retry-After") == "" {
		t.Fatal("the provider budget was not enforced", w.Code, w.Body.String())
	}
	_ = service
	failing, failingService, f := providerInfoFixture(t)
	f.rate.fail = true
	if w := serveProviderInfo(t, failing, providerInfoRequest(nil)); w.Code != http.StatusServiceUnavailable || failingService.calls != 0 {
		t.Fatal("an unknown rate outcome reached the read", w.Code)
	}
}

// The native refusals map to their status, and a result for another
// provider, without a token version or with an unsafe subject is
// unavailable.
func TestProviderInfoProjectsOnlyTheConfiguredProvider(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*providerInfoTestService)
		status int
		code   string
	}{
		{"denied", func(s *providerInfoTestService) { s.err = identity.ForbiddenError{} }, 403, "denied"},
		{"invalid", func(s *providerInfoTestService) { s.err = identityhttp.ErrInvalidInput }, 400, "invalid_request"},
		{"outage", func(s *providerInfoTestService) { s.err = errors.New("outage") }, 503, "unavailable"},
		{"other provider", func(s *providerInfoTestService) { s.result.ProviderID = "other" }, 503, "unavailable"},
		{"no token version", func(s *providerInfoTestService) { s.result.TokenVersion = 0 }, 503, "unavailable"},
		{"empty subject", func(s *providerInfoTestService) { s.result.ProviderSubject = "" }, 503, "unavailable"},
		{"control subject", func(s *providerInfoTestService) { s.result.ProviderSubject = "subject\u0007" }, 503, "unavailable"},
		{"invalid utf-8 subject", func(s *providerInfoTestService) { s.result.ProviderSubject = "\xff" }, 503, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service, _ := providerInfoFixture(t)
			tc.edit(service)
			w := serveProviderInfo(t, c, providerInfoRequest(nil))
			if w.Code != tc.status || providerInfoError(t, w) != tc.code || service.calls != 1 {
				t.Fatal("the native outcome was not projected exactly", w.Code, w.Body.String())
			}
		})
	}
}

// Construction refuses missing owners, an invalid provider and a cookie
// policy without a name.
func TestProviderInfoOperationRefusesIncompleteConfiguration(t *testing.T) {
	for name, edit := range map[string]func(*ProviderInfoConfig){
		"no sessions":   func(c *ProviderInfoConfig) { c.Sessions = nil },
		"no rate":       func(c *ProviderInfoConfig) { c.Rate = nil },
		"no service":    func(c *ProviderInfoConfig) { c.Service = nil },
		"no policy":     func(c *ProviderInfoConfig) { c.PolicyRevision = 0 },
		"no clock":      func(c *ProviderInfoConfig) { c.Now = nil },
		"long provider": func(c *ProviderInfoConfig) { c.ProviderID = strings.Repeat("p", 65) },
		"bad provider":  func(c *ProviderInfoConfig) { c.ProviderID = "a b" },
		"no cookie":     func(c *ProviderInfoConfig) { c.Cookie = session.CookiePolicy{} },
		"no network":    func(c *ProviderInfoConfig) { c.Network = identityhttp.NetworkConfig{} },
		"no duration":   func(c *ProviderInfoConfig) { c.MaximumDuration = 0 },
	} {
		c, _, _ := providerInfoFixture(t)
		edit(&c)
		if _, err := newProviderInfoOperation(c); err == nil {
			t.Fatal(name, "was admitted")
		}
	}
}
