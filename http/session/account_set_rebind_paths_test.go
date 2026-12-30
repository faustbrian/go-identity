package sessionhttp_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// rebindDebit answers the n-th atomic debit with the scripted failure.
type rebindDebit struct {
	transferDebit
	rejectAt, failAt int
}

func (b *rebindDebit) AdmitAtomicStrict(ctx context.Context, r ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	out, err := b.transferDebit.AdmitAtomicStrict(ctx, r)
	switch b.calls {
	case b.rejectAt:
		out.Allowed = false
		for i := range out.Decisions {
			out.Decisions[i].Allowed, out.Decisions[i].Reason, out.Decisions[i].Remaining, out.Decisions[i].RetryAfter = false, ratelimit.ReasonLimited, 0, 1500*time.Millisecond
		}
		return out, ratelimit.ErrRejected
	case b.failAt:
		return ratelimit.AtomicBatchDecision{}, errors.New("private limiter diagnostic")
	}
	return out, err
}

type rebindPaths struct {
	t       *testing.T
	f       *fixture
	marker  http.Cookie
	sync    string
	backend *rebindDebit
	config  sessionhttp.AccountSetRebindConfig
	result  sessionhttp.AccountSetRebindResult
	readErr error
	reads   int
}

func newRebindPaths(t *testing.T) *rebindPaths {
	t.Helper()
	p := &rebindPaths{t: t, f: newFixture(t, session.CredentialCookie), backend: &rebindDebit{}}
	browser, marker := newAccountSetCookie(t)
	p.marker = marker
	scope := accountSetBrowserScope()
	scope.ContainerID = browser.ContainerID
	spec, err := p.f.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Audience, spec.Authentication.Proof.Audience = scope.Audience, scope.Audience
	original, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	set, err := session.NewSessionSet(session.SessionSetSpec{TenantID: scope.TenantID, Origin: scope.Origin, Audience: scope.Audience,
		ContainerID: scope.ContainerID, Version: 2, ActiveSessionID: "another-session", Members: []session.SessionSetMember{
			{SessionID: spec.SessionID, UserID: spec.UserID, FamilyID: spec.FamilyID, Slot: 1},
			{SessionID: "another-session", UserID: "another-user", FamilyID: "another-family", Slot: 2},
		}})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	if p.sync, err = proof.Reveal(); err != nil {
		t.Fatal(err)
	}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: p.backend, Namespace: "account-rebind-paths", Key: [32]byte{1}, Now: p.f.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	now := p.f.config.Now()
	p.result = sessionhttp.AccountSetRebindResult{Set: set, Session: original, Slot: 1, ExpiresAt: now.Add(time.Minute), AdmissionExpiresAt: now.Add(time.Second)}
	p.config = sessionhttp.AccountSetRebindConfig{
		Network: p.f.config.Network, Origin: identityhttp.Origin(scope.Origin), Audience: scope.Audience, BootstrapKey: accountSetBootstrapKey(t),
		SessionCookie: p.f.config.Cookie, Rate: rate, MaximumDuration: time.Second, Now: p.f.config.Now,
		ReadMember: func(context.Context, sessionhttp.AccountSetRebindInput) (sessionhttp.AccountSetRebindResult, error) {
			p.reads++
			return p.result, p.readErr
		},
	}
	return p
}

func (p *rebindPaths) request() *http.Request {
	r := httptest.NewRequestWithContext(p.t.Context(), http.MethodPost, "https://tenant.example/v1/session/container/rebind", strings.NewReader(`{"sessionID":"session-a"}`))
	r.RequestURI = r.URL.RequestURI()
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", p.sync)
	r.AddCookie(&p.marker)
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: p.f.wire})
	return r
}

func (p *rebindPaths) serve(t *testing.T, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	op, err := sessionhttp.NewAccountSetRebindOperation(p.config)
	h := descriptorHandler(t, op, err)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), p.f.wire) {
		t.Fatal("rebind leaked custody or lost no-store")
	}
	return w
}

func withoutCookieNamed(r *http.Request, name string) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cookies {
		if c.Name != name {
			r.AddCookie(c)
		}
	}
}

func TestAccountSetRebindRefusesEachStageWithoutDelivery(t *testing.T) {
	for _, tc := range []struct {
		name          string
		mutate        func(*rebindPaths, *http.Request)
		status        int
		code, retry   string
		allow         string
		reads, debits int
	}{
		{"other path", func(_ *rebindPaths, r *http.Request) { r.URL.Path = "/v1/session/container/rebinds" }, 404, "not_found", "", "", 0, 0},
		{"other method", func(_ *rebindPaths, r *http.Request) { r.Method = http.MethodPut }, 405, "method_not_allowed", "", http.MethodPost, 0, 0},
		{"caller slot header", func(_ *rebindPaths, r *http.Request) { r.Header.Set("X-Account-Set-Caller-Slot", "1") }, 400, "invalid_request", "", "", 0, 0},
		{"foreign host", func(_ *rebindPaths, r *http.Request) { r.Host = "foreign.example" }, 421, "misdirected_request", "", "", 0, 0},
		{"foreign origin", func(_ *rebindPaths, r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403, "origin_denied", "", "", 0, 0},
		{"malformed session ID", func(_ *rebindPaths, r *http.Request) {
			r.Body, r.ContentLength = httpBodyString(`{"sessionID":""}`)
		}, 400, "invalid_request", "", "", 0, 0},
		{"malformed ordinary cookie", func(_ *rebindPaths, r *http.Request) {
			withoutCookieNamed(r, "__Host-identity_session")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, "invalid_request", "", "", 0, 0},
		{"address limited", func(p *rebindPaths, _ *http.Request) { p.backend.rejectAt = 1 }, 429, "rate_limited", "2", "", 0, 1},
		{"address limiter unavailable", func(p *rebindPaths, _ *http.Request) { p.backend.failAt = 1 }, 503, "unavailable", "", "", 0, 1},
		{"no container cookie", func(p *rebindPaths, r *http.Request) { withoutCookieNamed(r, p.marker.Name) }, 403, "rebind_denied", "", "", 0, 1},
		{"malformed container cookie", func(p *rebindPaths, r *http.Request) {
			withoutCookieNamed(r, p.marker.Name)
			r.AddCookie(&http.Cookie{Name: p.marker.Name, Value: "not-a-container"})
		}, 400, "invalid_request", "", "", 0, 1},
		{"member read unavailable", func(p *rebindPaths, _ *http.Request) { p.readErr = errors.New("private member diagnostic") }, 503, "unavailable", "", "", 1, 1},
		{"member read refuses a malformed token", func(p *rebindPaths, _ *http.Request) { p.readErr = session.ErrInvalidToken }, 400, "invalid_request", "", "", 1, 1},
		{"member read for another session", func(p *rebindPaths, _ *http.Request) {
			spec, _ := p.result.Session.Bindings()
			spec.SessionID = "session-z"
			p.result.Session, _ = session.NewSession(spec)
		}, 503, "unavailable", "", "", 1, 1},
		{"admission already elapsed", func(p *rebindPaths, _ *http.Request) { p.result.AdmissionExpiresAt = p.f.config.Now() }, 503, "unavailable", "", "", 1, 1},
		{"slot not assigned to the member", func(p *rebindPaths, _ *http.Request) { p.result.Slot = 2 }, 503, "unavailable", "", "", 1, 1},
		{"subject limited", func(p *rebindPaths, _ *http.Request) { p.backend.rejectAt = 2 }, 429, "rate_limited", "2", "", 1, 2},
		{"subject limiter unavailable", func(p *rebindPaths, _ *http.Request) { p.backend.failAt = 2 }, 503, "unavailable", "", "", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newRebindPaths(t)
			r := p.request()
			tc.mutate(p, r)
			r.RequestURI = r.URL.RequestURI()
			w := p.serve(t, r)
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != `{"error":"`+tc.code+`"}` || w.Header().Get("Retry-After") != tc.retry || w.Header().Get("Allow") != tc.allow ||
				p.reads != tc.reads || p.backend.calls != tc.debits || len(w.Result().Cookies()) != 0 {
				t.Fatalf("status=%d retry=%q allow=%q reads=%d debits=%d cookies=%d body=%s", w.Code, w.Header().Get("Retry-After"), w.Header().Get("Allow"), p.reads, p.backend.calls, len(w.Result().Cookies()), w.Body.String())
			}
		})
	}
}

func TestAccountSetRebindConstructionRefusesInvalidProfile(t *testing.T) {
	valid := newRebindPaths(t)
	if w := valid.serve(t, valid.request()); w.Code != http.StatusOK || len(w.Result().Cookies()) != 1 {
		t.Fatal("unmutated rebind profile did not serve", w.Code)
	}
	for name, mutate := range map[string]func(*sessionhttp.AccountSetRebindConfig){
		"no member reader": func(c *sessionhttp.AccountSetRebindConfig) { c.ReadMember = nil },
		"no clock":         func(c *sessionhttp.AccountSetRebindConfig) { c.Now = nil },
		"no limiter":       func(c *sessionhttp.AccountSetRebindConfig) { c.Rate = nil },
		"no cookie":        func(c *sessionhttp.AccountSetRebindConfig) { c.SessionCookie = session.CookiePolicy{} },
		"no tenant": func(c *sessionhttp.AccountSetRebindConfig) {
			c.Network.TenantHosts = nil
		},
		"insecure origin":  func(c *sessionhttp.AccountSetRebindConfig) { c.Origin = "http://tenant.example" },
		"no bootstrap key": func(c *sessionhttp.AccountSetRebindConfig) { c.BootstrapKey = session.DigestKey{} },
		"no audience":      func(c *sessionhttp.AccountSetRebindConfig) { c.Audience = "" },
		"slot named session cookie": func(c *sessionhttp.AccountSetRebindConfig) {
			cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity-account-slot-1", SameSite: http.SameSiteStrictMode})
			if err == nil {
				c.SessionCookie = cookie
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newRebindPaths(t)
			mutate(&p.config)
			if _, err := sessionhttp.NewAccountSetRebindOperation(p.config); err == nil {
				t.Fatal("invalid rebind profile constructed an operation")
			}
		})
	}
}

func httpBodyString(body string) (io.ReadCloser, int64) {
	return io.NopCloser(strings.NewReader(body)), int64(len(body))
}
