package sessionhttp_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type refreshPaths struct {
	f          *fixture
	config     sessionhttp.RefreshConfig
	csrf       string
	executions int
	built      func()
}

func newRefreshPaths(t *testing.T) *refreshPaths {
	t.Helper()
	p := &refreshPaths{f: newFixture(t, session.CredentialCookie)}
	lookup, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_csrf", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := p.f.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	state, err := original.Digest(csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	if p.f.observation.Session, err = session.NewSessionWithCSRF(spec, state); err != nil {
		t.Fatal(err)
	}
	if p.csrf, err = original.Reveal(); err != nil {
		t.Fatal(err)
	}
	executor := refreshExecution(func(context.Context, session.RotationRequest) (session.RotationExecution, error) {
		p.executions++
		return session.RotationExecution{}, identityhttp.ErrUnavailable
	})
	p.config = sessionhttp.RefreshConfig{
		GetConfig: p.f.config, Executor: executor,
		Rotation: session.RotationConfig{PolicyID: "session-self", PolicyVersion: 1, MaximumDuration: time.Second, LookupKey: lookup, TokenSize: 32, Cookie: p.f.config.Cookie},
		CSRFKey:  csrfKey, CSRFKeys: []session.CSRFKey{csrfKey}, CSRFCookie: cookie,
		TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
	}
	return p
}

func (p *refreshPaths) request(t *testing.T) *http.Request {
	r := request(p.f, true).WithContext(t.Context())
	r.Method, r.URL.Path = http.MethodPost, "/v1/session/refresh"
	body := `{"expectedVersion":1}`
	r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("X-CSRF-Token", p.csrf)
	return r
}

func (p *refreshPaths) serve(t *testing.T, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := sessionhttp.NewRefreshHandler(p.config)
	if err != nil {
		t.Fatal(err)
	}
	if p.built != nil {
		p.built()
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("refused refresh changed cookies or allowed caching")
	}
	return w
}

func setRefreshBody(r *http.Request, body string) {
	r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
}

// Every refresh refusal before rotation answers its exact status without
// rotating, reading or setting a cookie.
func TestCookieRefreshRefusesEachStageBeforeRotation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		setup       func(*refreshPaths)
		mutate      func(*http.Request)
		status      int
		code, allow string
		reads       int32
	}{
		{"other path", nil, func(r *http.Request) { r.URL.Path = "/v1/session/refreshes" }, 404, "not_found", "", 0},
		{"other method", nil, func(r *http.Request) { r.Method = http.MethodPut }, 405, "method_not_allowed", http.MethodPost, 0},
		{"query", nil, func(r *http.Request) { r.URL.RawQuery = "a=b" }, 400, "invalid_request", "", 0},
		{"retry key", nil, func(r *http.Request) { r.Header.Set("Idempotency-Key", "refresh-retry-key-1") }, 400, "invalid_request", "", 0},
		{"bearer credential", nil, func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") }, 400, "invalid_request", "", 0},
		{"foreign host", nil, func(r *http.Request) { r.Host = "foreign.example" }, 421, "misdirected_request", "", 0},
		{"zero expected version", nil, func(r *http.Request) { setRefreshBody(r, `{"expectedVersion":0}`) }, 400, "invalid_request", "", 0},
		{"no synchronizer", nil, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403, "origin_or_csrf_denied", "", 0},
		{"duplicate cookie", nil, func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) }, 400, "invalid_request", "", 0},
		{"malformed cookie", nil, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, "invalid_request", "", 0},
		{"no session cookie", nil, func(r *http.Request) { r.Header.Del("Cookie") }, 401, "unauthenticated", "", 0},
		{"session read fails", func(p *refreshPaths) { p.f.fail.Store(true) }, nil, 503, "unavailable", "", 1},
		{"limiter closed", func(p *refreshPaths) { p.built = func() { p.config.Rate.Close() } }, nil, 503, "unavailable", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newRefreshPaths(t)
			if tc.setup != nil {
				tc.setup(p)
			}
			r := p.request(t)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			r.RequestURI = r.URL.RequestURI()
			w := p.serve(t, r)
			want := `{"commitOutcome":"none","error":"` + tc.code + `"}`
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != want || w.Header().Get("Allow") != tc.allow || p.f.calls.Load() != tc.reads || p.executions != 0 {
				t.Fatalf("status=%d allow=%q reads=%d executions=%d body=%s", w.Code, w.Header().Get("Allow"), p.f.calls.Load(), p.executions, w.Body.String())
			}
		})
	}
}

func TestCookieRefreshConstructionRefusesInvalidConfiguration(t *testing.T) {
	valid := newRefreshPaths(t)
	if _, err := sessionhttp.NewRefreshHandler(valid.config); err != nil {
		t.Fatal("unmutated refresh configuration did not construct", err)
	}
	other, err := session.NewCSRFKey(2, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*sessionhttp.RefreshConfig){
		"no executor":                  func(c *sessionhttp.RefreshConfig) { c.Executor = nil },
		"rotation for another cookie":  func(c *sessionhttp.RefreshConfig) { c.Rotation.Cookie = session.CookiePolicy{} },
		"rotation outlives the bound":  func(c *sessionhttp.RefreshConfig) { c.Rotation.MaximumDuration = time.Minute },
		"invalid reader configuration": func(c *sessionhttp.RefreshConfig) { c.GetConfig.Now = nil },
		"duplicate key version":        func(c *sessionhttp.RefreshConfig) { c.CSRFKeys = append(c.CSRFKeys, c.CSRFKey) },
		"issuing key not retained":     func(c *sessionhttp.RefreshConfig) { c.CSRFKeys = []session.CSRFKey{other} },
		"issuing key material not retained": func(c *sessionhttp.RefreshConfig) {
			if c.CSRFKeys[0], err = session.NewCSRFKey(1, []byte(strings.Repeat("b", 32))); err != nil {
				t.Fatal(err)
			}
		},
		"synchronizer reuses the session cookie": func(c *sessionhttp.RefreshConfig) {
			cookie, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
			if err == nil {
				c.CSRFCookie = cookie
			}
		},
		"no trusted origin": func(c *sessionhttp.RefreshConfig) { c.TrustedOrigins = nil },
	} {
		t.Run(name, func(t *testing.T) {
			p := newRefreshPaths(t)
			mutate(&p.config)
			if _, err := sessionhttp.NewRefreshHandler(p.config); err == nil {
				t.Fatal("invalid refresh configuration constructed a handler")
			}
		})
	}
}

func (p *refreshPaths) committedExecutor(command *identity.CommandID) {
	p.config.Executor = refreshExecution(func(_ context.Context, input session.RotationRequest) (session.RotationExecution, error) {
		p.executions++
		rotationCommand, _ := input.Command()
		rotation, _ := rotationCommand.Rotation()
		source, _ := rotation.Source.Bindings()
		*command = rotation.Binding.CommandID
		receipt := identity.CommandResult{Binding: rotation.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "refresh-audit",
			Feature: &identity.FeatureReceipt{Operation: session.RotateOperation(), BeforeVersion: source.Version, AfterVersion: source.Version + 1}}
		return session.RotationExecution{Receipt: receipt, Session: rotation.Successor}, nil
	})
}

// handlerClock reads start until it has been read reads times, then the
// original session's last valid instant.
func (p *refreshPaths) handlerClock(reads int, count *int) {
	start, until := p.config.Now(), p.f.observation.ValidUntil
	p.config.Now = func() time.Time {
		*count++
		if *count > reads {
			return until
		}
		return start
	}
}

// The session is checked again when the handler starts and after the commit;
// either expiry withholds the replacement cookies.
func TestCookieRefreshRechecksTheOriginalSession(t *testing.T) {
	t.Run("at handler start", func(t *testing.T) {
		p := newRefreshPaths(t)
		reads := 0
		p.handlerClock(1, &reads)
		r := p.request(t)
		r.RequestURI = r.URL.RequestURI()
		w := p.serve(t, r)
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"commitOutcome":"none","error":"unavailable"}`+"\n" || reads != 2 || p.executions != 0 || p.f.calls.Load() != 1 {
			t.Fatalf("status=%d reads=%d executions=%d body=%s", w.Code, reads, p.executions, w.Body.String())
		}
	})
	t.Run("after commit", func(t *testing.T) {
		p := newRefreshPaths(t)
		var command identity.CommandID
		p.committedExecutor(&command)
		reads := 0
		p.handlerClock(2, &reads)
		r := p.request(t)
		r.RequestURI = r.URL.RequestURI()
		w := p.serve(t, r)
		want := `{"commandID":"` + string(command) + `","commitOutcome":"committed","error":"unavailable"}` + "\n"
		if w.Code != http.StatusServiceUnavailable || command == "" || w.Body.String() != want || p.executions != 1 {
			t.Fatalf("status=%d executions=%d body=%s", w.Code, p.executions, w.Body.String())
		}
	})
}

// A session already at the largest version cannot be rotated to a successor.
func TestCookieRefreshMaximalVersionIsUnavailable(t *testing.T) {
	p := newRefreshPaths(t)
	spec, err := p.f.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Version = ^uint64(0)
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.Session.Version = spec.Version
	if spec.Authority, err = session.NewAuthoritySnapshot(vector); err != nil {
		t.Fatal(err)
	}
	p.f.observation.Current = spec.Authority
	token, err := session.ParseCSRFToken(p.csrf)
	if err != nil {
		t.Fatal(err)
	}
	state, err := token.Digest(p.config.CSRFKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	if p.f.observation.Session, err = session.NewSessionWithCSRF(spec, state); err != nil {
		t.Fatal(err)
	}
	r := p.request(t)
	setRefreshBody(r, `{"expectedVersion":18446744073709551615}`)
	r.RequestURI = r.URL.RequestURI()
	w := p.serve(t, r)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"commitOutcome":"none","error":"unavailable"}`+"\n" || p.executions != 0 || p.f.calls.Load() != 1 {
		t.Fatalf("status=%d executions=%d body=%s", w.Code, p.executions, w.Body.String())
	}
}

func TestCookieRefreshRateLimitedCarriesRetryAfter(t *testing.T) {
	p := newRefreshPaths(t)
	h, err := sessionhttp.NewRefreshHandler(p.config)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 1000 {
		r := p.request(t)
		r.Header.Del("Cookie")
		r.RequestURI = r.URL.RequestURI()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusTooManyRequests {
			continue
		}
		if w.Body.String() != `{"commitOutcome":"none","error":"rate_limited"}`+"\n" || !wholeSecondRetry(w.Header().Get("Retry-After")) || i == 0 || p.executions != 0 {
			t.Fatalf("request %d: retry=%q body=%s", i, w.Header().Get("Retry-After"), w.Body.String())
		}
		return
	}
	t.Fatal("refresh budget never ran out")
}

// An executor that reports its commit together with a refusal leaves no
// successor to deliver: the answer is the refusal and names the committed
// command, without replacement cookies.
func TestCookieRefreshCommitWithRefusalIsDenied(t *testing.T) {
	p := newRefreshPaths(t)
	var command identity.CommandID
	p.config.Executor = refreshExecution(func(_ context.Context, input session.RotationRequest) (session.RotationExecution, error) {
		p.executions++
		rotationCommand, _ := input.Command()
		rotation, _ := rotationCommand.Rotation()
		source, _ := rotation.Source.Bindings()
		command = rotation.Binding.CommandID
		receipt := identity.CommandResult{Binding: rotation.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "refresh-audit",
			Feature: &identity.FeatureReceipt{Operation: session.RotateOperation(), BeforeVersion: source.Version, AfterVersion: source.Version + 1}}
		return session.RotationExecution{Receipt: receipt}, identity.ForbiddenError{}
	})
	r := p.request(t)
	r.RequestURI = r.URL.RequestURI()
	w := p.serve(t, r)
	want := `{"commandID":"` + string(command) + `","commitOutcome":"committed","error":"denied"}` + "\n"
	if w.Code != http.StatusForbidden || command == "" || w.Body.String() != want || p.executions != 1 {
		t.Fatalf("status=%d executions=%d body=%s", w.Code, p.executions, w.Body.String())
	}
}
