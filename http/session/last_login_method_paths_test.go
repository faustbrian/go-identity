package sessionhttp_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// lastMethodOperation returns the selected operation's own handler, so a
// request reaches its decoder without the router's path and method guard.
func lastMethodOperation(t *testing.T, c sessionhttp.LastLoginMethodConfig, id string) http.Handler {
	t.Helper()
	feature, err := sessionhttp.NewLastLoginMethodFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range feature.Operations() {
		if op.Record.OperationID == id {
			return op.Handler
		}
	}
	t.Fatalf("operation %s not selected", id)
	return nil
}

func TestLastLoginMethodConstructionRefusesInvalidPolicy(t *testing.T) {
	_, valid := lastMethodRouteConfig(t)
	if feature, err := sessionhttp.NewLastLoginMethodFeature(valid); err != nil || len(feature.Operations()) != 3 {
		t.Fatal("unmutated last-method configuration did not construct", err)
	}
	csrfKey := func(t *testing.T, version uint32, fill string) session.CSRFKey {
		t.Helper()
		key, err := session.NewCSRFKey(version, []byte(strings.Repeat(fill, 32)))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, *sessionhttp.LastLoginMethodConfig)
		want   error
	}{
		{"no sessions", func(_ *testing.T, c *sessionhttp.LastLoginMethodConfig) { c.Sessions = nil }, identityhttp.ErrInvalidInput},
		{"no clock", func(_ *testing.T, c *sessionhttp.LastLoginMethodConfig) { c.Now = nil }, identityhttp.ErrInvalidInput},
		{"duration too long", func(_ *testing.T, c *sessionhttp.LastLoginMethodConfig) { c.MaximumDuration = 31 * time.Second }, identityhttp.ErrInvalidInput},
		{"no csrf keys", func(_ *testing.T, c *sessionhttp.LastLoginMethodConfig) { c.CSRFKeys = nil }, identityhttp.ErrInvalidInput},
		{"seventeen csrf keys", func(t *testing.T, c *sessionhttp.LastLoginMethodConfig) {
			c.CSRFKeys = nil
			for v := range uint32(17) {
				c.CSRFKeys = append(c.CSRFKeys, csrfKey(t, v+1, "k"))
			}
		}, identityhttp.ErrInvalidInput},
		{"zero csrf key", func(_ *testing.T, c *sessionhttp.LastLoginMethodConfig) { c.CSRFKeys = []session.CSRFKey{{}} }, identityhttp.ErrInvalidInput},
		{"duplicate csrf key version", func(t *testing.T, c *sessionhttp.LastLoginMethodConfig) {
			c.CSRFKeys = []session.CSRFKey{csrfKey(t, 1, "a"), csrfKey(t, 1, "b")}
		}, identityhttp.ErrInvalidInput},
		{"invalid session cookie", func(_ *testing.T, c *sessionhttp.LastLoginMethodConfig) { c.Cookie = session.CookiePolicy{} }, identityhttp.ErrInvalidInput},
		{"no hint codec", func(_ *testing.T, c *sessionhttp.LastLoginMethodConfig) { c.Codec = nil }, identityhttp.ErrInvalidInput},
		{"session cookie named as the hint", func(t *testing.T, c *sessionhttp.LastLoginMethodConfig) {
			cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_last_method", SameSite: http.SameSiteLaxMode})
			if err != nil {
				t.Fatal(err)
			}
			c.Cookie = cookie
		}, identityhttp.ErrInvalidInput},
		{"no tenant hosts", func(_ *testing.T, c *sessionhttp.LastLoginMethodConfig) { c.Network.TenantHosts = nil }, identityhttp.ErrInvalidInput},
		{"plaintext trusted origin", func(_ *testing.T, c *sessionhttp.LastLoginMethodConfig) {
			c.TrustedOrigins = []identityhttp.Origin{"http://tenant.example"}
		}, identityhttp.ErrInvalidInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, c := lastMethodRouteConfig(t)
			tc.mutate(t, &c)
			feature, err := sessionhttp.NewLastLoginMethodFeature(c)
			if !errors.Is(err, tc.want) || len(feature.Operations()) != 0 {
				t.Fatalf("err=%v operations=%d", err, len(feature.Operations()))
			}
		})
	}
}

// Each decoder refusal answers with its own status before any session lookup,
// and none of them deletes the hint or touches the session.
func TestLastLoginMethodDecodeRefusesEachStage(t *testing.T) {
	const (
		get   = "identity.session.last-method-get"
		clear = "identity.session.last-method-clear"
	)
	for _, tc := range []struct {
		name, op     string
		mutate       func(*logoutFixture, *http.Request)
		status       int
		body, allow  string
		sessionReads int32
	}{
		{"other path", get, func(_ *logoutFixture, r *http.Request) { r.URL.Path = "/v1/session/last-method-gets" }, 404, `{"error":"not_found"}` + "\n", "", 0},
		{"escaped path", get, func(_ *logoutFixture, r *http.Request) { r.URL.RawPath = "/v1/session/last%2Dmethod-get" }, 404, `{"error":"not_found"}` + "\n", "", 0},
		{"other method", get, func(_ *logoutFixture, r *http.Request) { r.Method = http.MethodPut }, 405, `{"error":"method_not_allowed"}` + "\n", http.MethodGet, 0},
		{"clear by get", clear, func(_ *logoutFixture, r *http.Request) { r.Method = http.MethodGet }, 405, `{"error":"method_not_allowed"}` + "\n", http.MethodPost, 0},
		{"unparseable peer", get, func(_ *logoutFixture, r *http.Request) { r.RemoteAddr = "not-a-peer" }, 503, `{"error":"unavailable"}` + "\n", "", 0},
		{"read with body", get, func(_ *logoutFixture, r *http.Request) {
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader("x")), 1
		}, 400, `{"error":"invalid_request"}` + "\n", "", 0},
		{"duplicate session cookie", clear, func(f *logoutFixture, r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: f.wire})
		}, 400, `{"error":"invalid_request"}` + "\n", "", 0},
		{"malformed session token", clear, func(_ *logoutFixture, r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, `{"error":"invalid_request"}` + "\n", "", 0},
		// The request decoder refuses a second spelling of the synchronizer
		// header before the operation reads it, even with the same token.
		{"csrf header in two spellings", clear, func(f *logoutFixture, r *http.Request) {
			r.Header["x-csrf-token"] = []string{f.csrf}
		}, 400, `{"error":"invalid_request"}` + "\n", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := lastMethodRouteConfig(t)
			path := "/v1/session/last-method-get"
			if tc.op == clear {
				path = "/v1/session/last-method-clear"
			}
			r := lastMethodRequest(f, path, "", lastMethodHint(t, c, "password"), tc.op == clear)
			tc.mutate(f, r)
			r.RequestURI = r.URL.RequestURI()
			before := f.observation
			out := serveLastMethod(t, lastMethodOperation(t, c, tc.op), r)
			if out.Code != tc.status || out.Body.String() != tc.body || out.Header().Get("Allow") != tc.allow || len(out.Result().Cookies()) != 0 || f.calls.Load() != tc.sessionReads || f.executions != 0 || f.observation != before {
				t.Fatalf("status=%d allow=%q reads=%d body=%s", out.Code, out.Header().Get("Allow"), f.calls.Load(), out.Body.String())
			}
		})
	}
}

func TestLastLoginMethodClosedLimiterIsUnavailable(t *testing.T) {
	f, c := lastMethodRouteConfig(t)
	h := lastMethodRoutes(t, c)
	c.Rate.Close()
	out := serveLastMethod(t, h, lastMethodRequest(f, "/v1/session/last-method-get", "", lastMethodHint(t, c, "password"), false))
	if out.Code != http.StatusServiceUnavailable || out.Body.String() != `{"error":"unavailable"}`+"\n" || out.Header().Get("Retry-After") != "" || len(out.Result().Cookies()) != 0 || f.calls.Load() != 0 {
		t.Fatalf("status=%d retry=%q body=%s", out.Code, out.Header().Get("Retry-After"), out.Body.String())
	}
}

// The clear re-reads the clock after authorizing the synchronizer, so a
// session that expires in between keeps its hint.
func TestLastLoginMethodClearRechecksSessionBeforeDeleting(t *testing.T) {
	f, c := lastMethodRouteConfig(t)
	hint := lastMethodHint(t, c, "password")
	start, reads := c.Now(), 0
	c.Now = func() time.Time {
		reads++
		if reads > 1 {
			return f.observation.ValidUntil
		}
		return start
	}
	out := serveLastMethod(t, lastMethodRoutes(t, c), lastMethodRequest(f, "/v1/session/last-method-clear", "", hint, true))
	if out.Code != http.StatusServiceUnavailable || out.Body.String() != `{"error":"unavailable"}`+"\n" || reads != 2 || len(out.Result().Cookies()) != 0 || f.calls.Load() != 1 || f.executions != 0 {
		t.Fatalf("status=%d clock reads=%d session reads=%d body=%s", out.Code, reads, f.calls.Load(), out.Body.String())
	}
}

// A request that ends while its hint is being read answers unavailable instead
// of disclosing the decoded method.
func TestLastLoginMethodReadEndedDuringDecodeIsUnavailable(t *testing.T) {
	for _, path := range []string{"/v1/session/last-method-get", "/v1/session/last-method-check"} {
		t.Run(path, func(t *testing.T) {
			f, c := lastMethodRouteConfig(t)
			query := ""
			if strings.HasSuffix(path, "check") {
				query = "method=password"
			}
			r := lastMethodRequest(f, path, query, lastMethodHint(t, c, "password"), false)
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			steps := 0
			restore := sessionhttp.SetLastMethodReadStep(func() { steps++; cancel() })
			defer restore()
			out := serveLastMethod(t, lastMethodRoutes(t, c), r.WithContext(ctx))
			if out.Code != http.StatusServiceUnavailable || out.Body.String() != `{"error":"unavailable"}`+"\n" || steps != 1 || len(out.Result().Cookies()) != 0 || f.calls.Load() != 0 {
				t.Fatalf("status=%d steps=%d body=%s", out.Code, steps, out.Body.String())
			}
		})
	}
}

// The clear's own header reader refuses an ambiguous synchronizer by itself,
// independent of the request decoder that refuses it first on the wire.
func TestLastLoginMethodCSRFHeaderRefusesAmbiguity(t *testing.T) {
	f, _ := lastMethodRouteConfig(t)
	for _, tc := range []struct {
		name   string
		header http.Header
		want   error
	}{
		{"one token", http.Header{"X-Csrf-Token": {f.csrf}}, nil},
		{"two spellings", http.Header{"X-Csrf-Token": {f.csrf}, "x-csrf-token": {f.csrf}}, identityhttp.ErrInvalidInput},
		{"two values", http.Header{"X-Csrf-Token": {f.csrf, f.csrf}}, identityhttp.ErrInvalidInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := lastMethodRequest(f, "/v1/session/last-method-clear", "", nil, true)
			r.Header = tc.header
			if err := sessionhttp.LastMethodCSRF(r); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}
