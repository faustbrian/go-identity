package sessionhttp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func testCookieCompanion(t *testing.T) *sessionhttp.GetCookieCacheConfig {
	t.Helper()
	keys, err := keyring.New(map[string][]byte{"cookie-cache": make([]byte, 32)})
	if err != nil {
		t.Fatal("could not create fixture envelope keys")
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal("could not create fixture envelope service")
	}
	compan, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_companion", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("could not select the companion policy")
	}
	return &sessionhttp.GetCookieCacheConfig{
		Envelope: crypto, Cookie: compan, MaximumCookieBytes: 3800,
		Codec: session.EncryptedCacheConfig{
			Issuer: "identity-http", Environment: "test", DeploymentEpoch: 1,
			KeyReference: "cookie-cache", MaximumAge: 20 * time.Second, MaximumBytes: 32768,
		},
	}
}

func TestCookieCompanionGetUsesOriginalAuthority(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	f.config.CompanionCache = testCookieCompanion(t)
	h, err := sessionhttp.NewGetHandler(f.config)
	if err != nil {
		t.Fatal("ordinary cookie GET rejected its explicit companion policy")
	}
	run := func(credential bool, values ...*http.Cookie) (*http.Response, sessionhttp.GetResponse) {
		t.Helper()
		r := request(f, credential)
		for _, cookie := range values {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var result sessionhttp.GetResponse
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unexpected GET response shape")
		}
		response := w.Result()
		t.Cleanup(func() { _ = response.Body.Close() })
		return response, result
	}
	first, active := run(true)
	emitted := first.Cookies()
	if first.StatusCode != http.StatusOK || !active.Authenticated || active.Session == nil || active.Session.ID != "session-a" || f.calls.Load() != 1 || len(emitted) != 1 {
		t.Fatal("primary GET did not return the exact original session and sole companion cookie")
	}
	if len(first.Header.Values("Set-Cookie")[0]) > 3800 || emitted[0].Name != "__Host-identity_companion" || !emitted[0].Secure || !emitted[0].HttpOnly || emitted[0].Path != "/" || emitted[0].Domain != "" || emitted[0].MaxAge != 0 || !emitted[0].Expires.IsZero() {
		t.Fatal("companion cookie did not preserve the native browser-session policy")
	}
	f.fail.Store(true)
	warm, warmed := run(true, emitted[0])
	if warm.StatusCode != http.StatusOK || !warmed.Authenticated || warmed.Session == nil || *warmed.Session != *active.Session || f.calls.Load() != 1 {
		t.Fatal("warm owner-bound cache did not preserve the original session or reread primary")
	}
	for _, cookie := range warm.Cookies() {
		if cookie.Name != emitted[0].Name {
			t.Fatal("warm GET replaced the original credential")
		}
	}
	alone, untrusted := run(false, emitted[0])
	if alone.StatusCode != http.StatusOK || untrusted.Authenticated || untrusted.Principal != nil || len(alone.Cookies()) != 0 || f.calls.Load() != 1 {
		t.Fatal("companion cookie acted as authentication without the original")
	}
	duplicate, denied := run(true, emitted[0], emitted[0])
	if duplicate.StatusCode != http.StatusBadRequest || denied.Authenticated || len(duplicate.Cookies()) != 0 || f.calls.Load() != 1 {
		t.Fatal("duplicate companion custody reached the owner or received a cookie")
	}
	f.fail.Store(false)
	bad := *emitted[0]
	bad.Value = "not-an-owner-ciphertext"
	fallback, recovered := run(true, &bad)
	if fallback.StatusCode != http.StatusOK || !recovered.Authenticated || f.calls.Load() != 2 || len(fallback.Cookies()) != 1 {
		t.Fatal("invalid companion did not fall back once to the real primary")
	}
}

func TestCookieCompanionGetKeepsTheOriginalDeliveryCutoff(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	f.config.CompanionCache = testCookieCompanion(t)
	get, err := sessionhttp.NewGetHandler(f.config)
	if err != nil {
		t.Fatal("could not select the cache profile")
	}
	first := httptest.NewRecorder()
	get.ServeHTTP(first, request(f, true))
	response := first.Result()
	defer response.Body.Close()
	issued := response.Cookies()
	if first.Code != http.StatusOK || len(issued) != 1 || f.calls.Load() != 1 {
		t.Fatal("first read did not issue the owner-bound companion")
	}
	before := f.config.Now()
	cutoff := f.observation.ValidUntil
	var clockCalls atomic.Int32
	f.config.Now = func() time.Time {
		if clockCalls.Add(1) > 1 {
			return cutoff
		}
		return before
	}
	get, err = sessionhttp.NewGetHandler(f.config)
	if err != nil {
		t.Fatal("could not restore the transport around the same owner")
	}
	f.fail.Store(true)
	r := request(f, true)
	r.AddCookie(issued[0])
	expired := httptest.NewRecorder()
	get.ServeHTTP(expired, r)
	if expired.Code != http.StatusServiceUnavailable || strings.Contains(expired.Body.String(), "user-a") || expired.Header().Get("Set-Cookie") != "" || expired.Header().Get("X-Session-Version") != "" || f.calls.Load() != 1 {
		t.Fatal("warm evidence renewed its original cutoff or leaked metadata or a cookie")
	}
}

func TestCookieCompanionRejectsMixedReadAuthority(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.GetConfig){
		"bearer":           func(c *sessionhttp.GetConfig) { c.Transport = session.CredentialBearer },
		"second cache":     func(c *sessionhttp.GetConfig) { c.ReadOnly = c.Sessions },
		"alias original":   func(c *sessionhttp.GetConfig) { c.CompanionCache.Cookie = c.Cookie },
		"missing envelope": func(c *sessionhttp.GetConfig) { c.CompanionCache.Envelope = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, session.CredentialCookie)
			f.config.CompanionCache = testCookieCompanion(t)
			change(&f.config)
			if h, err := sessionhttp.NewGetHandler(f.config); h != nil || err == nil || f.calls.Load() != 0 {
				t.Fatal("mixed input was not rejected before owner work")
			}
		})
	}
}

func TestCookieCompanionSignoutRequiresPrimaryAndDeletesOnlyAfterNativeSuccess(t *testing.T) {
	f := newLogout(t, session.CredentialCookie)
	f.config.GetConfig.CompanionCache = testCookieCompanion(t)
	csrfCookie, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_logout_csrf", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("could not select the fixture synchronizer cookie")
	}
	f.config.CSRFCookie = &csrfCookie
	get, err := sessionhttp.NewGetHandler(f.config.GetConfig)
	if err != nil {
		t.Fatal("could not configure selected GET")
	}
	filled := httptest.NewRecorder()
	get.ServeHTTP(filled, request(f.fixture, true))
	filledResponse := filled.Result()
	defer filledResponse.Body.Close()
	values := filledResponse.Cookies()
	if filled.Code != http.StatusOK || len(values) != 1 || values[0].Name != "__Host-identity_companion" {
		t.Fatal("fixture did not receive an actual companion cookie")
	}
	call := func(proof string) *httptest.ResponseRecorder {
		t.Helper()
		r := logoutRequest(f, true)
		r.AddCookie(values[0])
		r.Header.Set("X-CSRF-Token", proof)
		return logoutServe(t, f, r)
	}
	f.fail.Store(true)
	failed := call(f.csrf)
	if failed.Code != http.StatusServiceUnavailable || len(failed.Header().Values("Set-Cookie")) != 0 || f.executions != 0 {
		t.Fatal("companion admission substituted for unavailable primary logout")
	}
	f.fail.Store(false)
	wrong, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal("could not generate another synchronizer")
	}
	wrongWire, _ := wrong.Reveal()
	denied := call(wrongWire)
	if denied.Code != http.StatusForbidden || len(denied.Header().Values("Set-Cookie")) != 0 || f.executions != 0 || !f.observation.Active {
		t.Fatal("wrong proof changed custody or reached native revocation")
	}
	finished := call(f.csrf)
	var result sessionhttp.SignOutResponse
	if finished.Code != http.StatusOK || json.Unmarshal(finished.Body.Bytes(), &result) != nil || !result.SignedOut || result.CommitOutcome != "committed" || f.executions != 1 || f.observation.Active {
		t.Fatal("native original-session signout did not commit")
	}
	response := finished.Result()
	defer response.Body.Close()
	deletions := response.Cookies()
	if len(deletions) != 3 {
		t.Fatal("signout did not clear the original, synchronizer and companion scopes")
	}
	names := map[string]bool{"__Host-identity_session": true, "__Host-identity_companion": true, "__Host-identity_logout_csrf": true}
	for _, deletion := range deletions {
		if !names[deletion.Name] || deletion.MaxAge != -1 || deletion.Value != "" || deletion.Path != "/" || deletion.Domain != "" || !deletion.Secure || deletion.SameSite != http.SameSiteLaxMode {
			t.Fatal("logout cleared an unowned cookie or changed its scope")
		}
		delete(names, deletion.Name)
	}
}
