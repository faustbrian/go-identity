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

type accountListTestService struct {
	calls  int
	result identity.AccountListResult
	err    error
	last   identity.AccountListRequest
}

func (s *accountListTestService) AccountList(_ context.Context, r identity.AccountListRequest) (identity.AccountListResult, error) {
	s.calls++
	s.last = r
	return s.result, s.err
}

// accountListFixture reuses the access-token fixture's session and strict
// backend: one verified cookie session of user-a in tenant-a.
func accountListFixture(t *testing.T) (AccountListConfig, *accountListTestService, *providerAccessTokenTestFixture) {
	t.Helper()
	f := providerAccessTokenHandlerFixture(t)
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: f.rate, Namespace: "account-list-test", Now: f.clock.Now, MaximumDuration: time.Second, EmergencyMaximumKeys: 256, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	service := &accountListTestService{result: identity.AccountListResult{Accounts: []identity.Account{
		{ID: "account-a", TenantID: "tenant-a", UserID: "user-a", Provider: "gitlab", Version: 2},
		{ID: "account-b", TenantID: "tenant-a", UserID: "user-a", Provider: "github", Version: 1},
	}}}
	return AccountListConfig{Network: f.config.Network, Sessions: f.config.Sessions, Accounts: service, Rate: rate, Cookie: f.config.Cookie, PolicyRevision: 3, Now: f.clock.Now, MaximumDuration: time.Second}, service, f
}

func accountListRequest(mutate func(*http.Request)) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://app.example/v1/account/list", nil)
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	if mutate != nil {
		mutate(r)
	}
	return r
}

func serveAccountListFeature(t *testing.T, c AccountListConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	feature, err := NewAccountListFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops := feature.Operations()
	if len(ops) != 1 || ops[0].Record.OperationID != accountListOperation || ops[0].Wire == nil {
		t.Fatal("the account list feature lost its operation or wire")
	}
	w := httptest.NewRecorder()
	ops[0].Handler.ServeHTTP(w, r)
	return w
}

func accountListError(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct{ Error string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatal("the refusal was not a no-store JSON error", w.Body.String())
	}
	return body.Error
}

// The signed-in user reads their own linked accounts, projected to the safe
// fields, under a caller derived from the session.
func TestAccountListServesTheSessionUsersAccounts(t *testing.T) {
	c, service, _ := accountListFixture(t)
	w := serveAccountListFeature(t, c, accountListRequest(nil))
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the account list was not served", w.Code, w.Body.String())
	}
	if w.Body.String() != `{"accounts":[{"accountID":"account-a","provider":"gitlab","version":2},{"accountID":"account-b","provider":"github","version":1}]}` {
		t.Fatal("the account list projection changed", w.Body.String())
	}
	got := service.last
	if service.calls != 1 || got.TenantID != "tenant-a" || got.UserID != "user-a" || got.ActorScope.PolicyRevision != 3 || got.ActorScope.Request.Subject.ID != "user-a" || got.ActorScope.Request.Resource.ID != "user-a" || got.ActorScope.Request.Action != accountListOperation {
		t.Fatal("the native read lost its session-derived scope", got)
	}
}

// Every malformed or unauthenticated request is refused before the native
// read, with the documented status.
func TestAccountListRefusesBeforeTheNativeRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
		code   string
	}{
		{"other path", func(r *http.Request) { r.URL.Path = "/v1/account/lists"; r.RequestURI = r.URL.RequestURI() }, 404, "not_found"},
		{"post", func(r *http.Request) { r.Method = http.MethodPost }, 405, "method_not_allowed"},
		{"query", func(r *http.Request) { r.URL.RawQuery = "x=1"; r.RequestURI = r.URL.RequestURI() }, 400, "invalid_request"},
		{"idempotency key", func(r *http.Request) { r.Header.Set("Idempotency-Key", "k") }, 400, "invalid_request"},
		{"plain http", func(r *http.Request) { r.TLS = nil; r.URL.Scheme = "http" }, 421, "misdirected_request"},
		{"no cookie", func(r *http.Request) { r.Header.Del("Cookie") }, 403, "denied"},
		{"malformed cookie", func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "short"})
		}, 400, "invalid_request"},
		{"duplicate cookie", func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
		}, 400, "invalid_request"},
		{"foreign session", func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("B", 42) + "A"})
		}, 403, "denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service, _ := accountListFixture(t)
			w := serveAccountListFeature(t, c, accountListRequest(tc.mutate))
			if w.Code != tc.status || accountListError(t, w) != tc.code || service.calls != 0 {
				t.Fatal("the request was not refused before the read", w.Code, w.Body.String())
			}
			if tc.status == 405 && w.Header().Get("Allow") != http.MethodGet {
				t.Fatal("405 lost its Allow header")
			}
		})
	}
}

// A known rate denial is 429 with a bounded Retry-After; an unknown rate
// outcome is unavailable. Neither reaches the native read.
func TestAccountListRateAdmission(t *testing.T) {
	c, _, f := accountListFixture(t)
	w := serveAccountListFeature(t, c, accountListRequest(nil))
	for i := 0; w.Code == http.StatusOK && i < 1000; i++ {
		w = serveAccountListFeature(t, c, accountListRequest(nil))
	}
	if w.Code != http.StatusTooManyRequests || accountListError(t, w) != "rate_limited" || w.Header().Get("Retry-After") == "" {
		t.Fatal("the budget was not enforced", w.Code, w.Body.String())
	}
	_ = f
	failing, failingService, failingFixture := accountListFixture(t)
	failingFixture.rate.fail = true
	w = serveAccountListFeature(t, failing, accountListRequest(nil))
	if w.Code != http.StatusServiceUnavailable || accountListError(t, w) != "unavailable" || failingService.calls != 0 {
		t.Fatal("an unknown rate outcome reached the read", w.Code, w.Body.String())
	}
}

// The native read's refusals map to their documented status, and a result
// that is not exactly the caller's bounded sorted page is unavailable.
func TestAccountListProjectsOnlyTheCallersExactPage(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*accountListTestService)
		status int
		code   string
	}{
		{"denied", func(s *accountListTestService) { s.err = identity.ForbiddenError{} }, 403, "denied"},
		{"invalid", func(s *accountListTestService) { s.err = identityhttp.ErrInvalidInput }, 400, "invalid_request"},
		{"outage", func(s *accountListTestService) { s.err = errors.New("outage") }, 503, "unavailable"},
		{"nil page", func(s *accountListTestService) { s.result.Accounts = nil }, 503, "unavailable"},
		{"next cursor", func(s *accountListTestService) { s.result.NextCursor = "more" }, 503, "unavailable"},
		{"foreign tenant", func(s *accountListTestService) { s.result.Accounts[0].TenantID = "tenant-b" }, 503, "unavailable"},
		{"foreign user", func(s *accountListTestService) { s.result.Accounts[0].UserID = "user-b" }, 503, "unavailable"},
		{"zero version", func(s *accountListTestService) { s.result.Accounts[0].Version = 0 }, 503, "unavailable"},
		{"unsorted", func(s *accountListTestService) {
			s.result.Accounts[0], s.result.Accounts[1] = s.result.Accounts[1], s.result.Accounts[0]
		}, 503, "unavailable"},
		{"bad account id", func(s *accountListTestService) { s.result.Accounts[1].ID = "account-z z" }, 503, "unavailable"},
		{"bad provider", func(s *accountListTestService) { s.result.Accounts[0].Provider = "git lab" }, 503, "unavailable"},
		{"over a page", func(s *accountListTestService) { s.result.Accounts = make([]identity.Account, 101) }, 503, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service, _ := accountListFixture(t)
			tc.edit(service)
			w := serveAccountListFeature(t, c, accountListRequest(nil))
			if w.Code != tc.status || accountListError(t, w) != tc.code || service.calls != 1 {
				t.Fatal("the native outcome was not projected exactly", w.Code, w.Body.String())
			}
		})
	}
	c, service, _ := accountListFixture(t)
	service.result.Accounts = []identity.Account{}
	if w := serveAccountListFeature(t, c, accountListRequest(nil)); w.Code != 200 || w.Body.String() != `{"accounts":[]}` {
		t.Fatal("an empty page was not served as an empty list", w.Body.String())
	}
}

// Construction refuses missing owners and a cookie policy without a name.
func TestAccountListFeatureRefusesIncompleteConfiguration(t *testing.T) {
	for name, edit := range map[string]func(*AccountListConfig){
		"no sessions": func(c *AccountListConfig) { c.Sessions = nil },
		"no accounts": func(c *AccountListConfig) { c.Accounts = nil },
		"no rate":     func(c *AccountListConfig) { c.Rate = nil },
		"no policy":   func(c *AccountListConfig) { c.PolicyRevision = 0 },
		"no clock":    func(c *AccountListConfig) { c.Now = nil },
		"no network":  func(c *AccountListConfig) { c.Network = identityhttp.NetworkConfig{} },
		"no cookie":   func(c *AccountListConfig) { c.Cookie = session.CookiePolicy{} },
		"no duration": func(c *AccountListConfig) { c.MaximumDuration = 0 },
	} {
		c, _, _ := accountListFixture(t)
		edit(&c)
		if _, err := NewAccountListFeature(c); err == nil {
			t.Fatal(name, "was admitted")
		}
	}
}
