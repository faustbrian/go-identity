package sessionhttp_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// Reuse the primary SessionService, actual synchronizer state and safe rate
// limiter from the existing logout fixture. Its revocation executor must never
// run: clearing this browser hint is not session mutation or signout.
func lastMethodRouteConfig(t *testing.T) (*logoutFixture, sessionhttp.LastLoginMethodConfig) {
	t.Helper()
	f := newLogout(t, session.CredentialCookie)
	key, err := session.NewLastLoginMethodKey(1, []byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_last_method", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	codec, err := session.NewLastLoginMethodCookieCodec(session.LastLoginMethodCookieConfig{
		Namespace: "identity.routes.test", NoticeVersion: "login-hint.en.1",
		Keys: []session.LastLoginMethodKey{key}, ActiveVersion: 1,
		Methods: []session.LoginMethodID{"password", "oidc.example-idp"}, Cookie: cookie,
	})
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	c := f.fixture.config
	return f, sessionhttp.LastLoginMethodConfig{
		Network: c.Network, Sessions: c.Sessions, Rate: c.Rate, Cookie: c.Cookie,
		Codec: codec, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
		CSRFKeys: []session.CSRFKey{csrfKey}, Now: c.Now, MaximumDuration: c.MaximumDuration,
	}
}

func lastMethodRoutes(t *testing.T, c sessionhttp.LastLoginMethodConfig) http.Handler {
	t.Helper()
	feature, err := sessionhttp.NewLastLoginMethodFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func lastMethodHint(t *testing.T, c sessionhttp.LastLoginMethodConfig, method session.LoginMethodID) *http.Cookie {
	t.Helper()
	cookie, err := c.Codec.Issue(t.Context(), c.Now(), "tenant-a", "https://tenant.example", method)
	if err != nil {
		t.Fatal(err)
	}
	return &cookie
}

func lastMethodRequest(f *logoutFixture, path, query string, hint *http.Cookie, clear bool) *http.Request {
	r := request(f.fixture, clear)
	r.URL.Path, r.URL.RawQuery = path, query
	r.RequestURI = path
	if query != "" {
		r.RequestURI += "?" + query
	}
	if hint != nil {
		r.AddCookie(hint)
	}
	if clear {
		r.Method = http.MethodPost
		r.Body = io.NopCloser(strings.NewReader("{}"))
		r.ContentLength = 2
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://tenant.example")
		r.Header.Set("X-CSRF-Token", f.csrf)
	}
	return r
}

func serveLastMethod(t *testing.T, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	out := httptest.NewRecorder()
	h.ServeHTTP(out, r)
	if out.Header().Get("Cache-Control") != "no-store" || out.Header().Get("X-CSRF-Token") != "" || out.Header().Get("Authorization") != "" {
		t.Fatal("advisory response became cacheable or issued authentication material")
	}
	return out
}

func TestLastLoginMethodReadsNeedOnlyScopedHintAndNeverAuthenticate(t *testing.T) {
	for _, mode := range []string{"password", "other-method", "absent", "expired", "tampered", "wrong-scope", "ambient-session"} {
		t.Run(mode, func(t *testing.T) {
			f, c := lastMethodRouteConfig(t)
			before := f.observation
			hint := lastMethodHint(t, c, "password")
			wantMethod, wantMatch := "password", true
			switch mode {
			case "other-method":
				hint = lastMethodHint(t, c, "oidc.example-idp")
				wantMethod, wantMatch = "oidc.example-idp", false
			case "absent":
				hint, wantMethod, wantMatch = nil, "", false
			case "expired":
				at := hint.Expires
				c.Now = func() time.Time { return at }
				wantMethod, wantMatch = "", false
			case "tampered":
				first := "A"
				if strings.HasPrefix(hint.Value, first) {
					first = "B"
				}
				hint.Value = first + hint.Value[1:]
				wantMethod, wantMatch = "", false
			case "wrong-scope":
				foreign, err := c.Codec.Issue(t.Context(), c.Now(), "tenant-b", "https://other.example", "password")
				if err != nil {
					t.Fatal(err)
				}
				hint, wantMethod, wantMatch = &foreign, "", false
			}
			// An unavailable session backend cannot affect advisory reads, even
			// when the browser also carries an unrelated ambient session cookie.
			f.fail.Store(true)
			h := lastMethodRoutes(t, c)
			for _, check := range []bool{false, true} {
				path, query := "/v1/session/last-method-get", ""
				want := map[string]any{}
				if wantMethod != "" {
					want["method"] = wantMethod
				}
				if check {
					path, query = "/v1/session/last-method-check", "method=password"
					want = map[string]any{"matches": wantMatch}
				}
				r := lastMethodRequest(f, path, query, hint, false)
				if mode == "ambient-session" {
					r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: f.wire})
				}
				out := serveLastMethod(t, h, r)
				var got map[string]any
				if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &got) != nil || len(got) != len(want) || len(out.Result().Cookies()) != 0 {
					t.Fatalf("advisory read changed response contract: status=%d", out.Code)
				}
				for key, value := range want {
					if got[key] != value {
						t.Fatalf("advisory read lost %s", key)
					}
				}
			}
			if f.calls.Load() != 0 || f.executions != 0 || f.observation != before {
				t.Fatal("advisory read consulted or changed session authority")
			}
		})
	}
}

func TestLastLoginMethodReadsRejectMalformedScopeAndQuery(t *testing.T) {
	for _, mode := range []string{"duplicate-hint", "get-query", "missing-method", "duplicate-method", "extra-query", "unknown-host", "plaintext"} {
		t.Run(mode, func(t *testing.T) {
			f, c := lastMethodRouteConfig(t)
			hint := lastMethodHint(t, c, "password")
			r := lastMethodRequest(f, "/v1/session/last-method-get", "", hint, false)
			wantStatus := http.StatusBadRequest
			switch mode {
			case "duplicate-hint":
				r.AddCookie(hint)
			case "get-query":
				r.URL.RawQuery = "method=password"
			case "missing-method":
				r.URL.Path = "/v1/session/last-method-check"
			case "duplicate-method":
				r.URL.Path, r.URL.RawQuery = "/v1/session/last-method-check", "method=password&method=password"
			case "extra-query":
				r.URL.Path, r.URL.RawQuery = "/v1/session/last-method-check", "method=password&tenant=other"
			case "unknown-host":
				r.Host, wantStatus = "other.example", http.StatusMisdirectedRequest
			case "plaintext":
				r.TLS = nil
			}
			r.RequestURI = r.URL.RequestURI()
			out := serveLastMethod(t, lastMethodRoutes(t, c), r)
			if out.Code != wantStatus || len(out.Result().Cookies()) != 0 || f.calls.Load() != 0 || f.executions != 0 {
				t.Fatalf("malformed advisory read reached authority or wrote state: status=%d", out.Code)
			}
		})
	}
}

func TestLastLoginMethodClearUsesCurrentSynchronizerAndOnlyDeletesHint(t *testing.T) {
	f, c := lastMethodRouteConfig(t)
	before := f.observation
	hint := lastMethodHint(t, c, "password")
	h := lastMethodRoutes(t, c)
	for _, present := range []bool{true, false} {
		var input *http.Cookie
		if present {
			input = hint
		}
		out := serveLastMethod(t, h, lastMethodRequest(f, "/v1/session/last-method-clear", "", input, true))
		var body map[string]any
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &body) != nil || len(body) != 1 || body["cleared"] != true {
			t.Fatalf("clear did not preserve repeat-success semantics: status=%d", out.Code)
		}
		cookies := out.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatal("clear removed more than the selected hint cookie")
		}
		want, err := c.Codec.ClearAttributes()
		if err != nil || cookies[0].String() != want.String() || cookies[0].Name == "__Host-identity_session" {
			t.Fatal("clear changed the cookie's exact deletion scope")
		}
		if f.calls.Load() == 0 || f.executions != 0 || f.observation != before {
			t.Fatal("clear skipped primary authentication or changed the session")
		}
	}
	// The unchanged actual owner must still admit the original session after
	// both a present-hint clear and an absent-hint repeat.
	if !originalGet(t, f.fixture).Authenticated {
		t.Fatal("clearing a hint invalidated the original session")
	}
}

func TestLastLoginMethodClearDenialsPreserveHintAndSession(t *testing.T) {
	for _, mode := range []string{"missing-session", "inactive-session", "missing-csrf", "wrong-csrf", "wrong-csrf-key", "duplicate-csrf", "wrong-origin", "unexpected-body", "query", "owner-outage", "original-authority-expired", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			f, c := lastMethodRouteConfig(t)
			hint := lastMethodHint(t, c, "password")
			r := lastMethodRequest(f, "/v1/session/last-method-clear", "", hint, true)
			wantStatus := http.StatusForbidden
			switch mode {
			case "missing-session":
				r.Header.Del("Cookie")
				r.AddCookie(hint)
			case "inactive-session":
				f.observation.Active = false
			case "missing-csrf":
				r.Header.Del("X-CSRF-Token")
			case "wrong-csrf":
				token, err := session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
				wire, err := token.Reveal()
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("X-CSRF-Token", wire)
			case "wrong-csrf-key":
				key, err := session.NewCSRFKey(1, []byte(strings.Repeat("b", 32)))
				if err != nil {
					t.Fatal(err)
				}
				c.CSRFKeys = []session.CSRFKey{key}
			case "duplicate-csrf":
				r.Header.Add("X-CSRF-Token", f.csrf)
				wantStatus = http.StatusBadRequest
			case "wrong-origin":
				r.Header.Set("Origin", "https://other.example")
			case "unexpected-body":
				body := `{"method":"password"}`
				r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
				wantStatus = http.StatusBadRequest
			case "query":
				r.URL.RawQuery = "method=password"
				r.RequestURI = r.URL.RequestURI()
				wantStatus = http.StatusBadRequest
			case "owner-outage":
				f.fail.Store(true)
				wantStatus = http.StatusServiceUnavailable
			case "original-authority-expired":
				c.Now = func() time.Time { return f.observation.ValidUntil }
				wantStatus = http.StatusServiceUnavailable
			case "cancelled":
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
				wantStatus = http.StatusServiceUnavailable
			}
			before := f.observation
			out := serveLastMethod(t, lastMethodRoutes(t, c), r)
			if out.Code != wantStatus || len(out.Result().Cookies()) != 0 || f.executions != 0 || f.observation != before {
				t.Fatalf("denied clear removed hint or changed session: status=%d", out.Code)
			}
		})
	}
}

func TestLastLoginMethodReadsShareSafeIPRateWithoutSessionLookup(t *testing.T) {
	f, c := lastMethodRouteConfig(t)
	h := lastMethodRoutes(t, c)
	for i := 0; i < 100; i++ {
		path, query := "/v1/session/last-method-get", ""
		if i%2 != 0 {
			path, query = "/v1/session/last-method-check", "method=password"
		}
		out := serveLastMethod(t, h, lastMethodRequest(f, path, query, nil, false))
		if out.Code != http.StatusOK || len(out.Result().Cookies()) != 0 {
			t.Fatal("safe IP budget denied early or advisory read wrote state")
		}
	}
	out := serveLastMethod(t, h, lastMethodRequest(f, "/v1/session/last-method-get", "", nil, false))
	if out.Code != http.StatusTooManyRequests || out.Header().Get("Retry-After") == "" || f.calls.Load() != 0 || f.executions != 0 || len(out.Result().Cookies()) != 0 {
		t.Fatal("advisory routes bypassed their shared safe IP budget")
	}
}
