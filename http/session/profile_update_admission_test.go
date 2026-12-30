package sessionhttp_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// profileUpdateConfigured builds the update handler after change adjusts the
// fixture and its configuration.
func profileUpdateConfigured(t *testing.T, native *profileUpdateScripted, change func(*fixture, *sessionhttp.ProfileUpdateConfig)) (*fixture, http.Handler) {
	t.Helper()
	f := newFixture(t, session.CredentialCookie)
	c := sessionhttp.ProfileUpdateConfig{
		Network: f.config.Network, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
		Sessions: f.config.Sessions, Native: native, Rate: f.config.Rate,
		Cookie: f.config.Cookie, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration,
	}
	if change != nil {
		change(f, &c)
	}
	feature, err := sessionhttp.NewProfileUpdateFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	return f, feature.Operations()[0].Handler
}

// Every refusal after decoding, at the host, the session read or admission,
// keeps its own status and never reaches the native update.
func TestProfileUpdateRefusesAtSessionAndAdmission(t *testing.T) {
	const body = `{"expectedVersion":"2","name":"Updated"}`
	for _, tc := range []struct {
		name   string
		change func(*fixture, *sessionhttp.ProfileUpdateConfig)
		built  func(*sessionhttp.ProfileUpdateConfig)
		mutate func(*http.Request)
		status int
		code   string
		reads  int32
	}{
		{"unmapped host", nil, nil, func(r *http.Request) { r.Host = "foreign.example" }, 421, "misdirected_request", 0},
		{"malformed session token", nil, nil, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, "invalid_request", 0},
		{"session read fails", func(f *fixture, _ *sessionhttp.ProfileUpdateConfig) { f.fail.Store(true) }, nil, nil, 503, "unavailable", 1},
		{"session elapsed", func(f *fixture, c *sessionhttp.ProfileUpdateConfig) {
			until := f.observation.ValidUntil
			c.Now = func() time.Time { return until }
		}, nil, nil, 403, "denied", 1},
		{"limiter closed", nil, func(c *sessionhttp.ProfileUpdateConfig) { c.Rate.Close() }, nil, 503, "unavailable", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			native := &profileUpdateScripted{result: profileUpdateCommitted}
			var config sessionhttp.ProfileUpdateConfig
			f, h := profileUpdateConfigured(t, native, func(f *fixture, c *sessionhttp.ProfileUpdateConfig) {
				if tc.change != nil {
					tc.change(f, c)
				}
				config = *c
			})
			if tc.built != nil {
				tc.built(&config)
			}
			r := profileUpdatePathsRequest(t, f, body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || w.Body.String() != `{"error":"`+tc.code+`"}` || f.calls.Load() != tc.reads || native.calls != 0 {
				t.Fatalf("status=%d reads=%d native=%d body=%q", w.Code, f.calls.Load(), native.calls, w.Body.String())
			}
		})
	}
}

func TestProfileUpdateRateLimitedCarriesRetryAfter(t *testing.T) {
	native := &profileUpdateScripted{result: profileUpdateCommitted}
	f, h := profileUpdateConfigured(t, native, nil)
	for i := range 1000 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, profileUpdatePathsRequest(t, f, `{"expectedVersion":"2","name":"Updated"}`))
		if w.Code != http.StatusTooManyRequests {
			continue
		}
		if w.Body.String() != `{"error":"rate_limited"}` || !wholeSecondRetry(w.Header().Get("Retry-After")) || i == 0 || native.calls != i {
			t.Fatalf("request %d: native=%d retry=%q body=%q", i, native.calls, w.Header().Get("Retry-After"), w.Body.String())
		}
		return
	}
	t.Fatal("profile update budget never ran out")
}
