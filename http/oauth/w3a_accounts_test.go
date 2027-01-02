package oauthhttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// Account list: each refusal changes one fact and stops before the owners
// after its stage. Handler clock readings are authenticate, admit, serve
// start and the final pre-write check.
func TestW3AAccountListRefusesEachStage(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*testing.T, *AccountListConfig, *providerAccessTokenTestFixture)
		status int
		code   string
		calls  int
	}{
		{"session outage", func(t *testing.T, c *AccountListConfig, f *providerAccessTokenTestFixture) {
			c.Sessions = w3aFailingSessions(t, f)
		}, 503, "unavailable", 0},
		{"expired before the read", func(_ *testing.T, c *AccountListConfig, f *providerAccessTokenTestFixture) {
			c.Now = w3aExpireAfter(f.clock.now, 2)
		}, 503, "unavailable", 0},
		{"expired before the write", func(_ *testing.T, c *AccountListConfig, f *providerAccessTokenTestFixture) {
			c.Now = w3aExpireAfter(f.clock.now, 3)
		}, 503, "unavailable", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service, f := accountListFixture(t)
			tc.edit(t, &c, f)
			w := serveAccountListFeature(t, c, accountListRequest(nil))
			w3aRefusal(t, w, tc.status, tc.code)
			if service.calls != tc.calls || strings.Contains(w.Body.String(), "account-a") {
				t.Fatal("the refusal was not pinned to its stage", service.calls, w.Body.String())
			}
		})
	}
}

// Account unlink: a non-canonical origin is refused at construction.
func TestW3AAccountUnlinkConstructionRefusesNonCanonicalOrigin(t *testing.T) {
	f := accountUnlinkFixture(t)
	if _, err := NewAccountUnlinkFeature(f.config); err != nil {
		t.Fatal("the valid configuration was refused", err)
	}
	f.config.Origin = "https://app.example/"
	if _, err := NewAccountUnlinkFeature(f.config); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a non-canonical origin was admitted", err)
	}
}

// Account unlink: handler clock readings are authenticate, admit, serve start
// and the check after the proof lookup.
func TestW3AAccountUnlinkRefusesEachStage(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		edit                  func(*testing.T, *accountUnlinkTestFixture, *http.Request)
		status                int
		code                  string
		rate, proofs, service int
	}{
		{"unparsable session token", func(_ *testing.T, _ *accountUnlinkTestFixture, r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "short"})
		}, 403, "denied", 0, 0, 0},
		{"session outage", func(t *testing.T, f *accountUnlinkTestFixture, _ *http.Request) {
			f.config.Sessions = w3aFailingSessions(t, &providerAccessTokenTestFixture{clock: &accessTokenResponseClock{now: w3aUnlinkNow}})
		}, 503, "unavailable", 0, 0, 0},
		{"expired at admission", func(_ *testing.T, f *accountUnlinkTestFixture, _ *http.Request) {
			f.config.Now = w3aExpireAfter(w3aUnlinkNow, 1)
		}, 403, "denied", 0, 0, 0},
		{"expired before the proof lookup", func(_ *testing.T, f *accountUnlinkTestFixture, _ *http.Request) {
			f.config.Now = w3aExpireAfter(w3aUnlinkNow, 2)
		}, 403, "denied", 1, 0, 0},
		{"expired after the proof lookup", func(_ *testing.T, f *accountUnlinkTestFixture, _ *http.Request) {
			f.config.Now = w3aExpireAfter(w3aUnlinkNow, 3)
		}, 503, "unavailable", 1, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := accountUnlinkFixture(t)
			r := accountUnlinkRequest(accountUnlinkBody(false), nil)
			tc.edit(t, f, r)
			w := serveAccountUnlinkFeature(t, f.config, r)
			w3aRefusal(t, w, tc.status, tc.code)
			if f.rate.calls != tc.rate || f.proofs.calls != tc.proofs || f.local.calls != tc.service || f.revocation.calls != 0 {
				t.Fatal("the refusal was not pinned to its stage", f.rate.calls, f.proofs.calls, f.local.calls)
			}
		})
	}
}

// w3aUnlinkNow is the shared access-token fixture instant the unlink fixture
// inherits.
var w3aUnlinkNow = time.Date(2026, 12, 15, 17, 0, 0, 0, time.UTC)

// Provider info: handler clock readings are authenticate, admit and the check
// after the native read.
func TestW3AProviderInfoRefusesEachStage(t *testing.T) {
	for _, tc := range []struct {
		name          string
		edit          func(*testing.T, *ProviderInfoConfig, *providerAccessTokenTestFixture, *http.Request)
		status        int
		code          string
		rate, service int
	}{
		{"unparsable session token", func(_ *testing.T, _ *ProviderInfoConfig, _ *providerAccessTokenTestFixture, r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "short"})
		}, 403, "denied", 1, 0},
		{"session outage", func(t *testing.T, c *ProviderInfoConfig, f *providerAccessTokenTestFixture, _ *http.Request) {
			c.Sessions = w3aFailingSessions(t, f)
		}, 503, "unavailable", 1, 0},
		{"expired at admission", func(_ *testing.T, c *ProviderInfoConfig, f *providerAccessTokenTestFixture, _ *http.Request) {
			c.Now = w3aExpireAfter(f.clock.now, 1)
		}, 403, "denied", 1, 0},
		{"expired after the native read", func(_ *testing.T, c *ProviderInfoConfig, f *providerAccessTokenTestFixture, _ *http.Request) {
			c.Now = w3aExpireAfter(f.clock.now, 2)
		}, 503, "unavailable", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service, f := providerInfoFixture(t)
			r := providerInfoRequest(nil)
			tc.edit(t, &c, f, r)
			w := serveProviderInfo(t, c, r)
			w3aRefusal(t, w, tc.status, tc.code)
			if f.rate.calls != tc.rate || service.calls != tc.service || strings.Contains(w.Body.String(), "provider-subject") {
				t.Fatal("the refusal was not pinned to its stage", f.rate.calls, service.calls)
			}
		})
	}
}

// Provider refresh: handler clock readings are authenticate, admit and serve
// start.
func TestW3AProviderRefreshRefusesEachStage(t *testing.T) {
	for _, tc := range []struct {
		name          string
		edit          func(*testing.T, *ProviderRefreshConfig, *providerAccessTokenTestFixture, *http.Request)
		status        int
		code          string
		rate, service int
	}{
		{"unparsable session token", func(_ *testing.T, _ *ProviderRefreshConfig, _ *providerAccessTokenTestFixture, r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "short"})
		}, 403, "denied", 1, 0},
		{"session outage", func(t *testing.T, c *ProviderRefreshConfig, f *providerAccessTokenTestFixture, _ *http.Request) {
			c.Sessions = w3aFailingSessions(t, f)
		}, 503, "unavailable", 1, 0},
		{"expired at admission", func(_ *testing.T, c *ProviderRefreshConfig, f *providerAccessTokenTestFixture, _ *http.Request) {
			c.Now = w3aExpireAfter(f.clock.now, 1)
		}, 403, "denied", 1, 0},
		{"expired before the native call", func(_ *testing.T, c *ProviderRefreshConfig, f *providerAccessTokenTestFixture, _ *http.Request) {
			c.Now = w3aExpireAfter(f.clock.now, 2)
		}, 403, "denied", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, service, f := providerRefreshFixture(t)
			r := providerRefreshRequest(providerRefreshBody, nil)
			tc.edit(t, &c, f, r)
			w := serveProviderRefresh(t, c, r)
			w3aRefusal(t, w, tc.status, tc.code)
			if f.rate.calls != tc.rate || service.calls != tc.service || strings.Contains(w.Body.String(), "commandID") {
				t.Fatal("the refusal was not pinned to its stage", f.rate.calls, service.calls)
			}
		})
	}
}

// A value JSON cannot encode is answered as a generic outage, never a partial
// or empty success.
func TestW3AProviderAccountJSONFallsBackToUnavailable(t *testing.T) {
	w := httptest.NewRecorder()
	writeProviderAccountJSON(w, http.StatusOK, make(chan int))
	w3aRefusal(t, w, http.StatusServiceUnavailable, "unavailable")
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatal("the fallback lost its no-store JSON headers")
	}
}

// A session whose absolute lifetime ended is refused even while the
// session-issue proof itself is still valid at that instant.
func TestW3AIssuedSessionCurrentRefusesAnExpiredSessionWithAValidProof(t *testing.T) {
	stamped := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	record, _ := databaseStampedOAuthSession(t, stamped)
	at := stamped.Add(2 * time.Hour)
	proof := auth.Proof{ID: "AwMDAwMDAwMDAwMDAwMDAw", Tenant: "tenant", Subject: "user", Method: "oauth", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity", IssuedAt: at.Add(-time.Second), ExpiresAt: at.Add(time.Minute)}
	use := auth.ProofUse{Tenant: "tenant", Subject: "user", Purpose: "session-issue", Audience: "identity"}
	valid := use
	valid.Now = at
	if proof.Validate(valid) != nil {
		t.Fatal("the control proof is not valid at the instant")
	}
	if issuedSessionCurrent(record, proof, use, at) {
		t.Fatal("a session past its lifetime was current")
	}
}
