package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"fmt"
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

type privacyDownloadPaths struct {
	t       *testing.T
	f       *fixture
	backend *privacyStatusRateBackend
	config  sessionhttp.PrivacyDownloadConfig
	csrf    string
	job     identity.CommandID
	proofs  string
	owners  int
	admit   func(context.Context, sessionhttp.PrivacyDownloadAdmit) error
}

func newPrivacyDownloadPaths(t *testing.T) *privacyDownloadPaths {
	t.Helper()
	// The synchronizer, job and capability come from the flow fixture because
	// they must parse; the handler only checks their syntax and the owners
	// here are fakes, so pairing them with this fixture's cookie is sound.
	flow := newPrivacyDownloadFlow(t, nil, nil)
	p := &privacyDownloadPaths{t: t, f: newFixture(t, session.CredentialCookie), backend: &privacyStatusRateBackend{}, csrf: flow.csrf, job: flow.job, proofs: flow.proofs}
	rate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: p.backend, Namespace: "privacy-download-paths", Key: [32]byte{4}, Now: p.f.config.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	p.admit = func(ctx context.Context, admit sessionhttp.PrivacyDownloadAdmit) error {
		return admit(ctx, "tenant-a", "user-a", "", 0)
	}
	p.config = sessionhttp.PrivacyDownloadConfig{
		Network: p.f.config.Network, Origin: "https://tenant.example", Audience: "identity-service",
		Cookie: p.f.config.Cookie, Rate: rate, Now: p.f.config.Now, MaximumDuration: time.Second,
		Issue: func(ctx context.Context, _ sessionhttp.PrivacyDownloadIssueInput, admit sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadIssueResult, error) {
			p.owners++
			return sessionhttp.PrivacyDownloadIssueResult{}, p.admit(ctx, admit)
		},
		Download: func(ctx context.Context, _ sessionhttp.PrivacyDownloadInput, admit sessionhttp.PrivacyDownloadAdmit) (sessionhttp.PrivacyDownloadResult, error) {
			p.owners++
			return sessionhttp.PrivacyDownloadResult{}, p.admit(ctx, admit)
		},
	}
	return p
}

func (p *privacyDownloadPaths) handler(t *testing.T, issue bool) http.Handler {
	t.Helper()
	ops, err := sessionhttp.NewPrivacyDownloadOperations(p.config)
	if err != nil || len(ops) != 2 {
		t.Fatal(err)
	}
	want := "identity.privacy-export.download"
	if issue {
		want = "identity.privacy-export.download-capability-issue"
	}
	for _, op := range ops {
		if op.Record.OperationID == want {
			return op.Handler
		}
	}
	t.Fatal("missing operation", want)
	return nil
}

func (p *privacyDownloadPaths) request(issue bool, body string) *http.Request {
	path := "/v1/privacy-export/download"
	if body == "" {
		body = fmt.Sprintf(`{"jobID":%q,"capability":%q}`, p.job, p.proofs)
	}
	if issue {
		path = "/v1/privacy-export/download-capability-issue"
		if strings.Contains(body, "capability") {
			body = fmt.Sprintf(`{"jobID":%q,"expectedVersion":7,"audience":"identity-service"}`, p.job)
		}
	}
	r := httptest.NewRequestWithContext(p.t.Context(), http.MethodPost, path, strings.NewReader(body))
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.8:1234", &tls.ConnectionState{}
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Content-Type", "application/json")
	if issue {
		r.Header.Set("X-CSRF-Token", p.csrf)
	}
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: p.f.wire})
	return r
}

func TestPrivacyDownloadRoutesRefuseEachStage(t *testing.T) {
	job := func(p *privacyDownloadPaths) string { return string(p.job) }
	for _, tc := range []struct {
		name        string
		issue       bool
		body        func(*privacyDownloadPaths) string
		setup       func(*privacyDownloadPaths)
		mutate      func(*http.Request)
		status      int
		code, allow string
		retry       string
		owners      int
	}{
		{"other path", false, nil, nil, func(r *http.Request) { r.URL.Path = "/v1/privacy-export/downloads" }, 404, "not_found", "", "", 0},
		{"other method", true, nil, nil, func(r *http.Request) { r.Method = http.MethodPut }, 405, "method_not_allowed", http.MethodPost, "", 0},
		{"query", false, nil, nil, func(r *http.Request) { r.URL.RawQuery = "a=b" }, 400, "invalid_request", "", "", 0},
		{"foreign host", false, nil, nil, func(r *http.Request) { r.Host = "foreign.example" }, 421, "misdirected_request", "", "", 0},
		{"foreign origin", true, nil, nil, func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403, "origin_denied", "", "", 0},
		{"retry key", false, nil, nil, func(r *http.Request) { r.Header.Set("Idempotency-Key", "download-retry-key") }, 400, "invalid_request", "", "", 0},
		{"bearer credential", false, nil, nil, func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") }, 400, "invalid_request", "", "", 0},
		{"duplicate cookie", false, nil, nil, func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) }, 400, "invalid_request", "", "", 0},
		{"no cookie", true, nil, nil, func(r *http.Request) { r.Header.Del("Cookie") }, 401, "download_denied", "", "", 0},
		{"malformed cookie", false, nil, nil, func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, "invalid_request", "", "", 0},
		{"malformed body", false, func(*privacyDownloadPaths) string { return `{"jobID":` }, nil, nil, 400, "invalid_request", "", "", 0},
		{"job ID not a string", false, func(*privacyDownloadPaths) string { return `{"jobID":1,"capability":"x"}` }, nil, nil, 400, "invalid_request", "", "", 0},
		{"malformed job ID", false, func(*privacyDownloadPaths) string { return `{"jobID":"job","capability":"x"}` }, nil, nil, 400, "invalid_request", "", "", 0},
		{"issue for another audience", true, func(p *privacyDownloadPaths) string {
			return fmt.Sprintf(`{"jobID":%q,"expectedVersion":7,"audience":"other"}`, job(p))
		}, nil, nil, 400, "invalid_request", "", "", 0},
		{"issue without synchronizer", true, nil, nil, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403, "origin_or_csrf_denied", "", "", 0},
		{"download with extra field", false, func(p *privacyDownloadPaths) string {
			return fmt.Sprintf(`{"jobID":%q,"capability":"x","extra":1}`, job(p))
		}, nil, nil, 400, "invalid_request", "", "", 0},
		{"download malformed capability", false, func(p *privacyDownloadPaths) string {
			return fmt.Sprintf(`{"jobID":%q,"capability":"not-a-capability"}`, job(p))
		}, nil, nil, 400, "invalid_request", "", "", 0},
		{"address limited", false, nil, func(p *privacyDownloadPaths) { p.backend.refuseAt = 1 }, nil, 429, "rate_limited", "", "1", 0},
		{"owner admits another tenant", true, nil, func(p *privacyDownloadPaths) {
			p.admit = func(ctx context.Context, admit sessionhttp.PrivacyDownloadAdmit) error {
				return admit(ctx, "tenant-b", "user-a", "", 0)
			}
		}, nil, 503, "unavailable", "", "", 1},
		{"owner admits twice", false, nil, func(p *privacyDownloadPaths) {
			p.admit = func(ctx context.Context, admit sessionhttp.PrivacyDownloadAdmit) error {
				_ = admit(ctx, "tenant-a", "user-a", "", 0)
				return admit(ctx, "tenant-a", "user-a", "", 0)
			}
		}, nil, 503, "unavailable", "", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPrivacyDownloadPaths(t)
			if tc.setup != nil {
				tc.setup(p)
			}
			body := ""
			if tc.body != nil {
				body = tc.body(p)
			}
			r := p.request(tc.issue, body)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			p.handler(t, tc.issue).ServeHTTP(w, r)
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != `{"error":"`+tc.code+`"}` || w.Header().Get("Allow") != tc.allow || w.Header().Get("Retry-After") != tc.retry ||
				p.owners != tc.owners || w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("status=%d allow=%q retry=%q owners=%d body=%s", w.Code, w.Header().Get("Allow"), w.Header().Get("Retry-After"), p.owners, w.Body.String())
			}
		})
	}
}

func TestPrivacyDownloadConstructionRefusesInvalidConfiguration(t *testing.T) {
	if ops, err := sessionhttp.NewPrivacyDownloadOperations(newPrivacyDownloadPaths(t).config); err != nil || len(ops) != 2 {
		t.Fatal("unmutated privacy download configuration did not construct", err)
	}
	for name, mutate := range map[string]func(*sessionhttp.PrivacyDownloadConfig){
		"no issue owner":    func(c *sessionhttp.PrivacyDownloadConfig) { c.Issue = nil },
		"no download owner": func(c *sessionhttp.PrivacyDownloadConfig) { c.Download = nil },
		"no clock":          func(c *sessionhttp.PrivacyDownloadConfig) { c.Now = nil },
		"no limiter":        func(c *sessionhttp.PrivacyDownloadConfig) { c.Rate = nil },
		"insecure origin":   func(c *sessionhttp.PrivacyDownloadConfig) { c.Origin = "http://tenant.example" },
		"no audience":       func(c *sessionhttp.PrivacyDownloadConfig) { c.Audience = "" },
		"no cookie":         func(c *sessionhttp.PrivacyDownloadConfig) { c.Cookie = session.CookiePolicy{} },
		"no tenant": func(c *sessionhttp.PrivacyDownloadConfig) {
			c.Network.TenantHosts = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPrivacyDownloadPaths(t)
			mutate(&p.config)
			if ops, err := sessionhttp.NewPrivacyDownloadOperations(p.config); err == nil || ops != nil {
				t.Fatal("invalid privacy download configuration constructed operations")
			}
		})
	}
}
