package sessionhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-rate-limit/v2/memory"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// signOutRefusal is the exact body of a sign-out refused before any command.
func signOutRefusal(t *testing.T, code string) string {
	t.Helper()
	body, err := json.Marshal(sessionhttp.SignOutResponse{CommitOutcome: "none", Error: code})
	if err != nil {
		t.Fatal(err)
	}
	return string(body) + "\n"
}

// cancellingBody cancels its request while the form body is read.
type cancellingBody struct{ cancel context.CancelFunc }

func (b cancellingBody) Read([]byte) (int, error) {
	b.cancel()
	return 0, context.Canceled
}
func (cancellingBody) Close() error { return nil }

func TestSignOutHTTPRefusesEachMalformedRequestBeforeTheCommand(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*logoutFixture, *http.Request) *http.Request
		status int
		code   string
	}{
		{"foreign path", func(_ *logoutFixture, r *http.Request) *http.Request {
			r.URL.Path = "/v1/session/signout-other"
			return r
		}, http.StatusNotFound, "not_found"},
		{"public realm", func(f *logoutFixture, r *http.Request) *http.Request {
			r.Host = "public.example"
			r.Header.Set("Origin", "https://public.example")
			return r
		}, http.StatusMisdirectedRequest, "misdirected_request"},
		{"unparsable peer", func(_ *logoutFixture, r *http.Request) *http.Request {
			r.RemoteAddr = "not-an-address"
			return r
		}, http.StatusServiceUnavailable, "unavailable"},
		{"malformed session cookie", func(_ *logoutFixture, r *http.Request) *http.Request {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
			return r
		}, http.StatusBadRequest, "invalid_request"},
		{"malformed csrf token", func(_ *logoutFixture, r *http.Request) *http.Request {
			r.Header.Set("X-CSRF-Token", "not-a-csrf-token")
			return r
		}, http.StatusBadRequest, "invalid_request"},
		{"cancelled while reading the body", func(_ *logoutFixture, r *http.Request) *http.Request {
			ctx, cancel := context.WithCancel(r.Context())
			r = r.WithContext(ctx)
			r.Header.Del("X-CSRF-Token")
			r.Body, r.ContentLength = cancellingBody{cancel}, 16
			return r
		}, http.StatusServiceUnavailable, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogout(t, session.CredentialCookie)
			f.config.Network.PublicHosts = []string{"public.example"}
			w := logoutServe(t, f, tc.edit(f, logoutRequest(f, true)))
			if w.Code != tc.status || w.Body.String() != signOutRefusal(t, tc.code) || f.executions != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatalf("status=%d body=%s executions=%d", w.Code, w.Body, f.executions)
			}
		})
	}
}

func TestSignOutHTTPRateDependencyFailureIsUnavailable(t *testing.T) {
	f := newLogout(t, session.CredentialCookie)
	store, err := memory.New(memory.Options{MaxKeys: 16, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: &failingShared{store}, Namespace: "signout-failing", Now: f.config.Now, Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
		return errors.New("private degraded diagnostic")
	}, MaximumDuration: time.Second, EmergencyMaximumKeys: 16})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	f.config.Rate = rate
	w := logoutServe(t, f, logoutRequest(f, true))
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != signOutRefusal(t, "unavailable") || strings.Contains(w.Body.String(), "diagnostic") || f.executions != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("a failing rate store admitted sign-out: status=%d body=%s", w.Code, w.Body)
	}
}

func TestSignOutHandlerRefusesBrokenMiddlewareAndABearerCompanion(t *testing.T) {
	f := newLogout(t, session.CredentialCookie)
	if h, err := sessionhttp.NewSignOutHandlerWithMiddleware(f.config, []identityhttp.MiddlewareDescriptor{{}}); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an unattributed middleware was admitted", err)
	}
	bearer := newLogout(t, session.CredentialBearer)
	bearer.config.CompanionCache = &sessionhttp.GetCookieCacheConfig{}
	if h, err := sessionhttp.NewSignOutHandler(bearer.config); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a cookie companion was combined with bearer sign-out", err)
	}
	if f.executions != 0 || bearer.executions != 0 {
		t.Fatal("construction ran a command")
	}
}

func TestAccountSetSignoutRefusesMalformedCustodyAndAnotherTrustedOrigin(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*accountSetGetFixture, *logoutFixture, *http.Request)
		status int
		code   string
	}{
		{"malformed marker", func(a *accountSetGetFixture, _ *logoutFixture, r *http.Request) {
			marker := a.marker
			marker.Value = "not-a-marker"
			r.AddCookie(&marker)
		}, http.StatusBadRequest, "invalid_request"},
		{"another trusted origin", func(a *accountSetGetFixture, f *logoutFixture, r *http.Request) {
			r.AddCookie(&a.marker)
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: f.wire})
			r.Header.Set("Origin", "https://other.example")
		}, http.StatusForbidden, "origin_denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			accounts := newAccountSetGetFixture(t)
			logout := newLogout(t, session.CredentialCookie)
			logout.config.AccountSet = accounts.config.AccountSet
			logout.config.Network.TenantHosts = append(logout.config.Network.TenantHosts, identityhttp.TenantHost{Host: "other.example", TenantID: "tenant-a"})
			logout.config.TrustedOrigins = append(logout.config.TrustedOrigins, "https://other.example")
			r := logoutRequest(logout, false)
			r.Header.Set("X-CSRF-Token", logout.csrf)
			tc.edit(accounts, logout, r)
			w := logoutServe(t, logout, r)
			if w.Code != tc.status || w.Body.String() != signOutRefusal(t, tc.code) || logout.executions != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatalf("status=%d body=%s executions=%d", w.Code, w.Body, logout.executions)
			}
		})
	}
}
