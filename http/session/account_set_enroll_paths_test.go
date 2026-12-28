package sessionhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type enrollPaths struct {
	t       *testing.T
	f       *fixture
	marker  http.Cookie
	sync    string
	backend *rebindDebit
	config  sessionhttp.AccountSetEnrollmentConfig
	enrolls int
}

func newEnrollPaths(t *testing.T) *enrollPaths {
	t.Helper()
	p := &enrollPaths{t: t, f: newFixture(t, session.CredentialCookie), backend: &rebindDebit{}}
	_, p.marker = newAccountSetCookie(t)
	proof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if p.sync, err = proof.Reveal(); err != nil {
		t.Fatal(err)
	}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: p.backend, Namespace: "account-enroll-paths", Key: [32]byte{1}, Now: p.f.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	scope := accountSetBrowserScope()
	p.config = sessionhttp.AccountSetEnrollmentConfig{
		Network: p.f.config.Network, Origin: identityhttp.Origin(scope.Origin), Audience: scope.Audience, BootstrapKey: accountSetBootstrapKey(t),
		SessionCookie: p.f.config.Cookie, Rate: rate, Now: p.f.config.Now, MaximumDuration: time.Second,
		ReadContainer: func(context.Context, session.SessionSetScope, session.SessionSetCredential) (session.SessionSet, time.Time, error) {
			t.Error("a refused enrollment read the container")
			return session.SessionSet{}, time.Time{}, identityhttp.ErrUnavailable
		},
		Enroll: func(context.Context, sessionhttp.AccountSetEnrollmentInput) (sessionhttp.AccountSetEnrollmentResult, error) {
			p.enrolls++
			return sessionhttp.AccountSetEnrollmentResult{}, identityhttp.ErrUnavailable
		},
	}
	return p
}

// request builds a first enrollment (expected version 0); member rows set
// their own version, caller slot and current synchronizer.
func (p *enrollPaths) request(body string) *http.Request {
	if body == "" {
		body = `{"joiningSessionID":"session-a","expectedSetVersion":0}`
	}
	r := httptest.NewRequestWithContext(p.t.Context(), http.MethodPost, "https://tenant.example/v1/session/container/enroll", strings.NewReader(body))
	r.RequestURI = r.URL.RequestURI()
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "browser-original-enrollment-key")
	r.Header.Set("X-CSRF-Token", p.sync)
	r.AddCookie(&p.marker)
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: p.f.wire})
	return r
}

func TestAccountSetEnrollmentRefusesEachStageBeforeTheOwner(t *testing.T) {
	member := `{"joiningSessionID":"session-a","expectedSetVersion":1}`
	for _, tc := range []struct {
		name        string
		body        string
		setup       func(*enrollPaths)
		mutate      func(*enrollPaths, *http.Request)
		status      int
		code, allow string
		retry       string
		debits      int
	}{
		{"other path", "", nil, func(_ *enrollPaths, r *http.Request) { r.URL.Path = "/v1/session/container/enrolls" }, 404, "not_found", "", "", 0},
		{"other method", "", nil, func(_ *enrollPaths, r *http.Request) { r.Method = http.MethodPut }, 405, "method_not_allowed", http.MethodPost, "", 0},
		{"query", "", nil, func(_ *enrollPaths, r *http.Request) { r.URL.RawQuery = "a=b" }, 400, "invalid_request", "", "", 0},
		{"foreign host", "", nil, func(_ *enrollPaths, r *http.Request) { r.Host = "foreign.example" }, 421, "misdirected_request", "", "", 0},
		{"foreign origin", "", nil, func(_ *enrollPaths, r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403, "origin_denied", "", "", 0},
		{"short retry key", "", nil, func(_ *enrollPaths, r *http.Request) { r.Header.Set("Idempotency-Key", "short") }, 400, "invalid_request", "", "", 0},
		{"no expected version", `{"joiningSessionID":"session-a"}`, nil, nil, 400, "invalid_request", "", "", 0},
		{"maximum expected version", `{"joiningSessionID":"session-a","expectedSetVersion":18446744073709551615}`, nil, nil, 400, "invalid_request", "", "", 0},
		{"no container cookie", "", nil, func(p *enrollPaths, r *http.Request) { withoutCookieNamed(r, p.marker.Name) }, 403, "enrollment_denied", "", "", 0},
		{"malformed container cookie", "", nil, func(p *enrollPaths, r *http.Request) {
			withoutCookieNamed(r, p.marker.Name)
			r.AddCookie(&http.Cookie{Name: p.marker.Name, Value: "not-a-container"})
		}, 400, "invalid_request", "", "", 0},
		{"no synchronizer", "", nil, func(_ *enrollPaths, r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403, "enrollment_denied", "", "", 0},
		{"caller slot on first enrollment", "", nil, func(_ *enrollPaths, r *http.Request) { r.Header.Set("X-Account-Set-Caller-Slot", "1") }, 400, "invalid_request", "", "", 0},
		{"member without caller slot", member, nil, nil, 400, "invalid_request", "", "", 0},
		{"member caller slot out of range", member, nil, func(_ *enrollPaths, r *http.Request) { r.Header.Set("X-Account-Set-Caller-Slot", "9") }, 400, "invalid_request", "", "", 0},
		{"member without current synchronizer", member, nil, func(_ *enrollPaths, r *http.Request) { r.Header.Set("X-Account-Set-Caller-Slot", "1") }, 403, "enrollment_denied", "", "", 0},
		{"no ordinary cookie", "", nil, func(_ *enrollPaths, r *http.Request) { withoutCookieNamed(r, "__Host-identity_session") }, 403, "enrollment_denied", "", "", 0},
		{"malformed ordinary cookie", "", nil, func(_ *enrollPaths, r *http.Request) {
			withoutCookieNamed(r, "__Host-identity_session")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, "invalid_request", "", "", 0},
		{"address limited", "", func(p *enrollPaths) { p.backend.rejectAt = 1 }, nil, 429, "rate_limited", "", "2", 1},
		{"address limiter unavailable", "", func(p *enrollPaths) { p.backend.failAt = 1 }, nil, 503, "unavailable", "", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newEnrollPaths(t)
			if tc.setup != nil {
				tc.setup(p)
			}
			r := p.request(tc.body)
			if tc.mutate != nil {
				tc.mutate(p, r)
			}
			r.RequestURI = r.URL.RequestURI()
			op, err := sessionhttp.NewAccountSetEnrollmentOperation(p.config)
			w := httptest.NewRecorder()
			descriptorHandler(t, op, err).ServeHTTP(w, r)
			want := `{"commitOutcome":"none","error":"` + tc.code + `"}`
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != want || w.Header().Get("Allow") != tc.allow || w.Header().Get("Retry-After") != tc.retry ||
				p.backend.calls != tc.debits || p.enrolls != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatalf("status=%d allow=%q retry=%q debits=%d enrolls=%d body=%s", w.Code, w.Header().Get("Allow"), w.Header().Get("Retry-After"), p.backend.calls, p.enrolls, w.Body.String())
			}
		})
	}
}

func TestAccountSetEnrollmentConstructionRefusesInvalidProfile(t *testing.T) {
	valid := newEnrollPaths(t)
	if _, err := sessionhttp.NewAccountSetEnrollmentOperation(valid.config); err != nil {
		t.Fatal("unmutated enrollment profile did not construct", err)
	}
	for name, mutate := range map[string]func(*sessionhttp.AccountSetEnrollmentConfig){
		"no enroll owner":     func(c *sessionhttp.AccountSetEnrollmentConfig) { c.Enroll = nil },
		"no container reader": func(c *sessionhttp.AccountSetEnrollmentConfig) { c.ReadContainer = nil },
		"no clock":            func(c *sessionhttp.AccountSetEnrollmentConfig) { c.Now = nil },
		"no limiter":          func(c *sessionhttp.AccountSetEnrollmentConfig) { c.Rate = nil },
		"no cookie":           func(c *sessionhttp.AccountSetEnrollmentConfig) { c.SessionCookie = session.CookiePolicy{} },
		"no tenant":           func(c *sessionhttp.AccountSetEnrollmentConfig) { c.Network.TenantHosts = nil },
		"insecure origin":     func(c *sessionhttp.AccountSetEnrollmentConfig) { c.Origin = "http://tenant.example" },
		"no bootstrap key":    func(c *sessionhttp.AccountSetEnrollmentConfig) { c.BootstrapKey = session.DigestKey{} },
		"no audience":         func(c *sessionhttp.AccountSetEnrollmentConfig) { c.Audience = "" },
	} {
		t.Run(name, func(t *testing.T) {
			p := newEnrollPaths(t)
			mutate(&p.config)
			if _, err := sessionhttp.NewAccountSetEnrollmentOperation(p.config); err == nil {
				t.Fatal("invalid enrollment profile constructed an operation")
			}
		})
	}
}
