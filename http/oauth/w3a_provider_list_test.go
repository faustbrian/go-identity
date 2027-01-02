package oauthhttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/providers"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

// w3aListControl observes and steers the rate backend without owning it.
type w3aListControl struct {
	calls  int
	reject bool
}

// w3aListRate admits through the real in-memory primitive, or rejects with a
// 1.5s retry hint when its control selects reject.
type w3aListRate struct {
	*providerAccessTokenTestRate
	control *w3aListControl
}

func (r *w3aListRate) AdmitStrict(ctx context.Context, request ratelimit.Request) (ratelimit.Decision, error) {
	r.control.calls++
	if r.control.reject {
		return ratelimit.Decision{Allowed: false, Remaining: 0, Limit: request.Policy.Limit(), Reset: request.Now.Add(request.Policy.Period()), RetryAfter: 1500 * time.Millisecond, Reason: ratelimit.ReasonLimited}, ratelimit.ErrRejected
	}
	return r.providerAccessTokenTestRate.AdmitStrict(ctx, request)
}

// w3aListCatalog answers from the real catalog, optionally with a larger page
// than requested or a replaced result.
type w3aListCatalog struct {
	real    providers.Catalog
	limit   int
	replace func(providers.ProviderListResult) providers.ProviderListResult
	calls   int
}

func (c *w3aListCatalog) ProviderList(ctx context.Context, r providers.ProviderListRequest) (providers.ProviderListResult, error) {
	c.calls++
	if c.limit != 0 {
		r.Limit, _ = providers.NewPageLimit(c.limit)
	}
	result, err := c.real.ProviderList(ctx, r)
	if c.replace != nil {
		result = c.replace(result)
	}
	return result, err
}

func w3aProviderList(t *testing.T) (ProviderListConfig, *w3aListCatalog, *w3aListControl) {
	t.Helper()
	github, err := providers.NewGitHub(providers.GitHubConfig{Version: 1, ClientID: "w3a-client", ClientSecret: []byte("test-only-w3a-catalog-secret"), RedirectURI: "https://app.example/github/callback"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(github.Close)
	gitlab, err := providers.NewGitLab(providers.GitLabConfig{Version: 1, ClientID: "w3a-client", ClientSecret: []byte("test-only-w3a-catalog-secret"), RedirectURI: "https://app.example/gitlab/callback"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gitlab.Close)
	real, err := providers.NewCatalog(providers.CatalogConfig{Providers: []oauth.Provider{gitlab, github}, CursorKey: []byte(strings.Repeat("k", 32))})
	if err != nil {
		t.Fatal(err)
	}
	store, err := memory.New(memory.Options{MaxKeys: 256, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	var order []string
	control := &w3aListControl{}
	backend := &w3aListRate{providerAccessTokenTestRate: &providerAccessTokenTestRate{Store: store, order: &order}, control: control}
	now := func() time.Time { return time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC) }
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: backend, Namespace: "w3a-provider-list", Now: now, MaximumDuration: time.Second, EmergencyMaximumKeys: 256, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	catalog := &w3aListCatalog{real: real}
	return ProviderListConfig{Catalog: catalog, Rate: rate, MaximumDuration: time.Second, Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 16384, MaximumURLBytes: 2048, MaximumBodyBytes: 1024, MaximumDecodedBytes: 1024, MaximumFields: 8, MaximumDepth: 4}, MaximumForwardedHops: 1, PublicHosts: []string{"app.example"}}}, catalog, control
}

func w3aProviderListRequest(method, target string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, target, nil)
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.8:1234"
	return r
}

func w3aServeProviderList(t *testing.T, c ProviderListConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := NewProviderListHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("the answer lost its no-store headers")
	}
	return w
}

const w3aProviderListURL = "https://app.example/v1/oauth/provider-list?limit=1"

func TestW3AProviderListConstructionRefusesInvalidNetwork(t *testing.T) {
	c, _, _ := w3aProviderList(t)
	if _, err := NewProviderListHandler(c); err != nil {
		t.Fatal("the valid configuration was refused", err)
	}
	c.Network.MaximumForwardedHops = 0
	if h, err := NewProviderListHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid network was admitted", err)
	}
}

// An unknown path and a wrong method on the handler itself are refused
// before the rate debit and the catalog.
func TestW3AProviderListRefusesPathAndMethod(t *testing.T) {
	for _, tc := range []struct {
		name, method, target string
		status               int
		code, allow          string
	}{
		{"unknown path", http.MethodGet, "https://app.example/v1/oauth/provider-lists?limit=1", 404, "not_found", ""},
		{"post", http.MethodPost, w3aProviderListURL, 405, "method_not_allowed", http.MethodGet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, catalog, rate := w3aProviderList(t)
			w := w3aServeProviderList(t, c, w3aProviderListRequest(tc.method, tc.target))
			w3aRefusal(t, w, tc.status, tc.code)
			if w.Header().Get("Allow") != tc.allow || rate.calls != 0 || catalog.calls != 0 {
				t.Fatal("the refusal reached an owner or lost its Allow header", w.Header().Get("Allow"))
			}
		})
	}
}

// A retry hint with a fractional second rounds up.
func TestW3AProviderListRoundsAFractionalRetryUp(t *testing.T) {
	c, catalog, rate := w3aProviderList(t)
	rate.reject = true
	w := w3aServeProviderList(t, c, w3aProviderListRequest(http.MethodGet, w3aProviderListURL))
	w3aRefusal(t, w, http.StatusTooManyRequests, "rate_limited")
	if w.Header().Get("Retry-After") != "2" || catalog.calls != 0 {
		t.Fatal("a 1.5s retry hint was not rounded up to 2", w.Header().Get("Retry-After"))
	}
}

// A page larger than the requested limit, and an empty page that still
// carries a continuation, are each unavailable.
func TestW3AProviderListRefusesAnInconsistentPage(t *testing.T) {
	c, _, _ := w3aProviderList(t)
	w := w3aServeProviderList(t, c, w3aProviderListRequest(http.MethodGet, w3aProviderListURL))
	if w.Code != http.StatusOK {
		t.Fatal("the control page was not served", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		name string
		edit func(*w3aListCatalog)
	}{
		{"more rows than the limit", func(c *w3aListCatalog) { c.limit = 2 }},
		{"empty page with a continuation", func(c *w3aListCatalog) {
			c.replace = func(r providers.ProviderListResult) providers.ProviderListResult {
				if r.NextCursor.String() == "" {
					t.Fatal("the control result has no continuation")
				}
				return providers.ProviderListResult{NextCursor: r.NextCursor}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, catalog, _ := w3aProviderList(t)
			tc.edit(catalog)
			w := w3aServeProviderList(t, c, w3aProviderListRequest(http.MethodGet, w3aProviderListURL))
			w3aRefusal(t, w, http.StatusServiceUnavailable, "unavailable")
			if catalog.calls != 1 || strings.Contains(w.Body.String(), "github") {
				t.Fatal("an inconsistent page was served", w.Body.String())
			}
		})
	}
}

// A cancellation landing after the catalog answered and before encoding
// serves no page.
func TestW3AProviderListCancelledBeforeEncodingServesNothing(t *testing.T) {
	c, catalog, _ := w3aProviderList(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reached := false
	providerListEncodeCheckpoint = func(context.Context) { reached = true; cancel() }
	t.Cleanup(func() { providerListEncodeCheckpoint = func(context.Context) {} })
	w := w3aServeProviderList(t, c, w3aProviderListRequest(http.MethodGet, w3aProviderListURL).WithContext(ctx))
	w3aRefusal(t, w, http.StatusServiceUnavailable, "unavailable")
	if !reached || catalog.calls != 1 || strings.Contains(w.Body.String(), "github") {
		t.Fatal("a page was served after cancellation", w.Body.String())
	}
}

// Operation middleware binds around the pipeline and the bound handler keeps
// the no-store headers; an unbound or invalid binding is refused.
func TestW3AProviderListBindsOperationMiddleware(t *testing.T) {
	c, catalog, _ := w3aProviderList(t)
	h, err := NewProviderListHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	bound, err := identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/reference", Middleware: identityhttp.Middleware{Name: "w3a-observe", Phase: identityhttp.MiddlewareBeforeAuth, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ran++; next.ServeHTTP(w, r) })
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	bound.ServeHTTP(w, w3aProviderListRequest(http.MethodGet, w3aProviderListURL))
	if w.Code != http.StatusOK || ran != 1 || catalog.calls != 1 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("the bound handler lost its middleware or headers", w.Code, ran)
	}
	for _, tc := range []struct {
		name    string
		handler *providerListHandler
		m       []identityhttp.MiddlewareDescriptor
	}{
		{"nil handler", nil, nil},
		{"no pipeline", &providerListHandler{}, nil},
		{"invalid middleware", h.(*providerListHandler), []identityhttp.MiddlewareDescriptor{{Owner: "identity/reference"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if out, err := tc.handler.WithOperationMiddleware(tc.m); out != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("the binding was admitted", err)
			}
		})
	}
}
