package oauthhttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
)

// Each construction refusal isolates one invalid field of an otherwise valid
// configuration.
func TestW3AProviderAccessTokenConstructionRefusesEachInvalidField(t *testing.T) {
	if _, err := NewProviderAccessTokenHandler(providerAccessTokenHandlerFixture(t).config); err != nil {
		t.Fatal("the valid configuration was refused", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*ProviderAccessTokenConfig)
	}{
		{"provider id", func(c *ProviderAccessTokenConfig) { c.ProviderID = "not an id" }},
		{"network", func(c *ProviderAccessTokenConfig) { c.Network.MaximumForwardedHops = 0 }},
		{"non-canonical origin", func(c *ProviderAccessTokenConfig) { c.Origin = "https://app.example/" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := providerAccessTokenHandlerFixture(t).config
			tc.edit(&c)
			if h, err := NewProviderAccessTokenHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("the invalid field was admitted", err)
			}
		})
	}
}

// A request that does not resolve to the configured tenant origin is denied
// before any rate debit, session read or native call.
func TestW3AProviderAccessTokenRefusesForeignHostBeforeOwners(t *testing.T) {
	for _, tc := range []struct {
		name string
		host string
		edit func(*ProviderAccessTokenConfig)
	}{
		{"unknown host", "other.example", func(*ProviderAccessTokenConfig) {}},
		{"public realm", "public.example", func(c *ProviderAccessTokenConfig) { c.Network.PublicHosts = []string{"public.example"} }},
		{"other tenant origin", "b.example", func(c *ProviderAccessTokenConfig) {
			c.Network.TenantHosts = append(c.Network.TenantHosts, identityhttp.TenantHost{Host: "b.example", TenantID: "tenant-a"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := providerAccessTokenHandlerFixture(t)
			tc.edit(&f.config)
			r := providerAccessTokenHandlerRequest()
			r.Host, r.URL.Host = tc.host, tc.host
			w := serveProviderAccessToken(t, f, r)
			w3aRefusal(t, w, http.StatusForbidden, "denied")
			if f.rate.calls != 0 || f.reader.calls != 0 || f.service.calls != 0 {
				t.Fatal("a foreign host reached a protected owner")
			}
		})
	}
}

// Each refusal below changes one fact of the valid request or fixture and is
// pinned to its stage: the owners after that stage are never reached.
func TestW3AProviderAccessTokenRefusesEachStage(t *testing.T) {
	for _, tc := range []struct {
		name    string
		edit    func(*testing.T, *providerAccessTokenTestFixture, *http.Request)
		status  int
		code    string
		rate    int
		session int
	}{
		{"duplicate session cookie", func(_ *testing.T, _ *providerAccessTokenTestFixture, r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
		}, 400, "invalid_request", 0, 0},
		{"incomplete body", func(_ *testing.T, _ *providerAccessTokenTestFixture, r *http.Request) {
			body := `{"accountID":"account-a","scopes":["email"]}`
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		}, 400, "invalid_request", 0, 0},
		{"unparsable session token", func(_ *testing.T, _ *providerAccessTokenTestFixture, r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "short"})
		}, 403, "denied", 1, 0},
		{"session outage", func(t *testing.T, f *providerAccessTokenTestFixture, _ *http.Request) {
			f.config.Sessions = w3aFailingSessions(t, f)
		}, 503, "unavailable", 1, 0},
		{"expired at admission", func(_ *testing.T, f *providerAccessTokenTestFixture, _ *http.Request) {
			f.config.Now = w3aExpireAfter(f.clock.now, 1)
		}, 403, "denied", 1, 1},
		{"expired before the native call", func(_ *testing.T, f *providerAccessTokenTestFixture, _ *http.Request) {
			f.config.Now = w3aExpireAfter(f.clock.now, 2)
		}, 403, "denied", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := providerAccessTokenHandlerFixture(t)
			r := providerAccessTokenHandlerRequest()
			tc.edit(t, f, r)
			w := serveProviderAccessToken(t, f, r)
			w3aRefusal(t, w, tc.status, tc.code)
			if f.rate.calls != tc.rate || f.reader.calls != tc.session || f.service.calls != 0 || strings.Contains(w.Body.String(), "accessToken") {
				t.Fatal("the refusal reached a later owner", f.rate.calls, f.reader.calls, f.service.calls)
			}
		})
	}
}

// Native outcomes without a usable command identity, an invalid access
// request and an uncommitted result each map to their exact refusal.
func TestW3AProviderAccessTokenMapsNativeOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		call   func(*testing.T, *providerAccessTokenTestFixture, context.Context, ProviderAccessTokenInput) (oauth.AccessTokenResult, error)
		status int
		code   string
	}{
		{"in progress without a valid command", func(*testing.T, *providerAccessTokenTestFixture, context.Context, ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
			return oauth.AccessTokenResult{}, identity.InProgressError{CommandID: "not a command", RetryAfter: time.Second}
		}, 503, "unavailable"},
		{"conflict without a valid command", func(*testing.T, *providerAccessTokenTestFixture, context.Context, ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
			return oauth.AccessTokenResult{}, identity.ConflictError{CommandID: "not a command"}
		}, 503, "unavailable"},
		{"invalid access request", func(*testing.T, *providerAccessTokenTestFixture, context.Context, ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
			return oauth.AccessTokenResult{}, oauth.AccessTokenInvalidRequestError{}
		}, 400, "invalid_request"},
		{"result expired before the write", func(t *testing.T, f *providerAccessTokenTestFixture, ctx context.Context, in ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
			if err := in.ConsumeProviderRate(ctx, "tenant-a", "user-a", "account-a", "configured"); err != nil {
				t.Fatal(err)
			}
			// The result's own clock passes its expiry after construction, so the
			// borrow refuses before anything is written.
			clock := &w3aHookClock{now: f.clock.now}
			scopes, _ := oauth.NewScopeSet([]string{"email"})
			result, err := oauth.NewAccessTokenResult([]byte("synthetic-access-value"), f.clock.now.Add(time.Minute), scopes, identity.CommitOutcomeCommitted, clock)
			if err != nil {
				t.Fatal(err)
			}
			clock.now = clock.now.Add(2 * time.Minute)
			return result, nil
		}, 503, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := providerAccessTokenHandlerFixture(t)
			f.service.call = func(ctx context.Context, in ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
				return tc.call(t, f, ctx, in)
			}
			w := serveProviderAccessToken(t, f, providerAccessTokenHandlerRequest())
			w3aRefusal(t, w, tc.status, tc.code)
			if f.service.calls != 1 || w.Header().Get("Retry-After") != "" || strings.Contains(w.Body.String(), "synthetic-access-value") || strings.Contains(w.Body.String(), "commandID") {
				t.Fatal("the native outcome leaked a token, command or retry hint", w.Body.String())
			}
		})
	}
}

// w3aFlipContext reports live on its first Err reading and cancelled after,
// the deterministic form of a cancellation landing inside ConsumeProviderRate.
type w3aFlipContext struct {
	context.Context
	reads atomic.Int32
}

func (c *w3aFlipContext) Err() error {
	if c.reads.Add(1) > 1 {
		return context.Canceled
	}
	return nil
}

// A cancellation after the handoff is claimed is unavailable, and the claim
// stays spent so a retry cannot consume the same debit again.
func TestW3AProviderRateHandoffCancelledAfterClaimIsUnavailable(t *testing.T) {
	admission := func() (*providerAccessTokenAdmission, ProviderAccessTokenInput) {
		a := &providerAccessTokenAdmission{lifetime: context.Background(), tenant: "tenant-a", user: "user-a", account: "account-a", provider: "configured"}
		return a, ProviderAccessTokenInput{admission: a}
	}
	a, in := admission()
	live := context.WithValue(context.Background(), providerAccessTokenRateKey{}, a)
	if err := in.ConsumeProviderRate(live, "tenant-a", "user-a", "account-a", "configured"); err != nil {
		t.Fatal("the live handoff was refused", err)
	}
	a, in = admission()
	flip := &w3aFlipContext{Context: context.WithValue(context.Background(), providerAccessTokenRateKey{}, a)}
	if _, ok := errors.AsType[identity.UnavailableError](in.ConsumeProviderRate(flip, "tenant-a", "user-a", "account-a", "configured")); !ok || flip.reads.Load() != 2 || !a.consumed.Load() {
		t.Fatal("a cancellation after the claim was not unavailable with the claim spent")
	}
}

type w3aHookClock struct {
	now  time.Time
	hook func()
}

func (c *w3aHookClock) Now() time.Time {
	if c.hook != nil {
		c.hook()
	}
	return c.now
}

// A request cancelled while the token is borrowed commits nothing.
func TestW3AAccessTokenResponseCancelledDuringBorrowCommitsNothing(t *testing.T) {
	clock := &w3aHookClock{now: time.Date(2026, 12, 15, 17, 0, 0, 0, time.UTC)}
	scopes, _ := oauth.NewScopeSet([]string{"email"})
	result, err := oauth.NewAccessTokenResult([]byte("synthetic-access-value"), clock.now.Add(time.Minute), scopes, identity.CommitOutcomeCommitted, clock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock.hook = cancel
	w := httptest.NewRecorder()
	started, err := writeAccessTokenResponse(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "https://app.example/v1/account/access-token", nil), result)
	if started || !errors.Is(err, identityhttp.ErrUnavailable) || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("a cancelled borrow committed a response", started, err, w.Body.String())
	}
}
