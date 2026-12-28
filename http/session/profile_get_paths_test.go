package sessionhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type profileFunc func(context.Context, identity.ProfileGetRequest) (identity.ProfileGetResult, error)

func (f profileFunc) ProfileGet(ctx context.Context, req identity.ProfileGetRequest) (identity.ProfileGetResult, error) {
	return f(ctx, req)
}

// steppedNow returns start for the first n reads and a minute later after,
// counting every read in calls.
func steppedNow(start time.Time, n int, calls *int) func() time.Time {
	return func() time.Time {
		*calls++
		if *calls > n {
			return start.Add(time.Minute)
		}
		return start
	}
}

type profileGetPaths struct {
	f      *fixture
	config sessionhttp.ProfileGetConfig
	calls  int
	clock  int
	result identity.ProfileGetResult
	err    error
}

func newProfileGetPaths(t *testing.T) *profileGetPaths {
	t.Helper()
	p := &profileGetPaths{f: newFixture(t, session.CredentialCookie)}
	p.result = identity.ProfileGetResult{User: identity.UserProfile{ID: "user-a", TenantID: "tenant-a", Name: "Ada", Version: 7}, Version: 7}
	native := profileFunc(func(context.Context, identity.ProfileGetRequest) (identity.ProfileGetResult, error) {
		p.calls++
		return p.result, p.err
	})
	p.config = sessionhttp.ProfileGetConfig{Network: p.f.config.Network, Sessions: p.f.config.Sessions, Profile: native, Rate: p.f.config.Rate, Cookie: p.f.config.Cookie, PolicyRevision: 1, Now: p.f.config.Now, MaximumDuration: p.f.config.MaximumDuration}
	return p
}

func (p *profileGetPaths) handler(t *testing.T) http.Handler {
	t.Helper()
	feature, err := sessionhttp.NewProfileGetFeature(p.config)
	return featureHandler(t, feature, err)
}

func (p *profileGetPaths) request() *http.Request {
	r := request(p.f, true)
	r.URL.Path = "/v1/profile/get"
	r.RequestURI = "/v1/profile/get"
	return r
}

func serveProfile(t *testing.T, h http.Handler, r *http.Request) (*httptest.ResponseRecorder, string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("profile response changed privacy or cookie custody")
	}
	return w, w.Body.String()
}

func profileField(name string, value identity.AttributeValue) identity.AttributeUpdate {
	return identity.AttributeUpdate{Name: name, Value: value}
}

func profileString(s string) identity.AttributeValue {
	return identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: s}}
}

// Every field kind is projected losslessly and in order: integers as decimal
// strings, times in UTC and lists as given.
func TestProfileGetProjectsEveryFieldKind(t *testing.T) {
	p := newProfileGetPaths(t)
	at := time.Date(2026, 3, 4, 5, 6, 7, 800, time.FixedZone("x", 3600))
	p.result.User.AdditionalFields = []identity.AttributeUpdate{
		profileField("nickname", profileString("ada")),
		profileField("score", identity.AttributeValue{Kind: identity.AttributeInt64, Scalar: identity.AttributeScalar{Kind: identity.AttributeInt64, Int64: -9007199254740993}}),
		profileField("joined", identity.AttributeValue{Kind: identity.AttributeTime, Scalar: identity.AttributeScalar{Kind: identity.AttributeTime, Time: at}}),
		profileField("verified", identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool, Bool: true}}),
		profileField("tags", identity.AttributeValue{Kind: identity.AttributeStringList, List: []identity.AttributeScalar{{Kind: identity.AttributeString, String: "b"}, {Kind: identity.AttributeString, String: "a"}}}),
	}
	w, body := serveProfile(t, p.handler(t), p.request())
	want := `{"user":{"id":"user-a","name":"Ada","image":"","version":"7","additionalFields":[` +
		`{"name":"nickname","kind":"string","value":"ada"},` +
		`{"name":"score","kind":"int64","value":"-9007199254740993"},` +
		`{"name":"joined","kind":"time","value":"2026-03-04T04:06:07.0000008Z"},` +
		`{"name":"verified","kind":"bool","value":true},` +
		`{"name":"tags","kind":"string-list","value":["b","a"]}]},"version":"7"}`
	if w.Code != http.StatusOK || body != want || p.calls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", w.Code, p.calls, body)
	}
}

// A native projection the transport cannot represent exactly is withheld as
// unavailable rather than truncated or partly disclosed.
func TestProfileGetWithholdsUnrepresentableProjection(t *testing.T) {
	invalid := string([]byte{0xff})
	list := func(n int, s string) identity.AttributeValue {
		v := identity.AttributeValue{Kind: identity.AttributeStringList}
		for range n {
			v.List = append(v.List, identity.AttributeScalar{Kind: identity.AttributeString, String: s})
		}
		return v
	}
	big := make([]identity.AttributeUpdate, 0, 65)
	for i := range 65 {
		big = append(big, profileField(strings.Repeat("f", i+1), profileString(strings.Repeat("x", 4096))))
	}
	for name, fields := range map[string][]identity.AttributeUpdate{
		"empty name":          {profileField("", profileString("a"))},
		"long name":           {profileField(strings.Repeat("n", 129), profileString("a"))},
		"duplicate name":      {profileField("a", profileString("1")), profileField("a", profileString("2"))},
		"long string":         {profileField("a", profileString(strings.Repeat("s", 4097)))},
		"invalid string":      {profileField("a", profileString(invalid))},
		"zero time":           {profileField("a", identity.AttributeValue{Kind: identity.AttributeTime, Scalar: identity.AttributeScalar{Kind: identity.AttributeTime}})},
		"long list":           {profileField("a", list(65, "x"))},
		"invalid list member": {profileField("a", list(1, invalid))},
		"unknown kind":        {profileField("a", identity.AttributeValue{Kind: identity.AttributeKind("unknown")})},
		"aggregate budget":    big[:65],
	} {
		t.Run(name, func(t *testing.T) {
			p := newProfileGetPaths(t)
			p.result.User.AdditionalFields = fields
			w, body := serveProfile(t, p.handler(t), p.request())
			if w.Code != http.StatusServiceUnavailable || body != `{"error":"unavailable"}` || p.calls != 1 {
				t.Fatalf("status=%d calls=%d body=%s", w.Code, p.calls, body)
			}
		})
	}
}

func TestProfileGetRefusesEachStageWithItsOwnStatus(t *testing.T) {
	for _, tc := range []struct {
		name          string
		mutate        func(*profileGetPaths, *http.Request)
		status        int
		body, allow   string
		session, prof int
		clock         int
	}{
		{"other path", func(_ *profileGetPaths, r *http.Request) { r.URL.Path = "/v1/profile/gets" }, 404, `{"error":"not_found"}`, "", 0, 0, -1},
		{"other method", func(_ *profileGetPaths, r *http.Request) { r.Method = http.MethodPost }, 405, `{"error":"method_not_allowed"}`, http.MethodGet, 0, 0, -1},
		{"malformed session token", func(p *profileGetPaths, r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "not-a-token"})
		}, 400, `{"error":"invalid_request"}`, "", 0, 0, -1},
		{"session read fails", func(p *profileGetPaths, _ *http.Request) { p.f.fail.Store(true) }, 503, `{"error":"unavailable"}`, "", 1, 0, -1},
		{"session elapsed at read", func(p *profileGetPaths, _ *http.Request) { p.config.Now = steppedNow(p.config.Now(), 0, &p.clock) }, 403, `{"error":"denied"}`, "", 1, 0, 1},
		{"session elapsed at admission", func(p *profileGetPaths, _ *http.Request) { p.config.Now = steppedNow(p.config.Now(), 1, &p.clock) }, 503, `{"error":"unavailable"}`, "", 1, 0, 2},
		{"session elapsed before profile read", func(p *profileGetPaths, _ *http.Request) { p.config.Now = steppedNow(p.config.Now(), 2, &p.clock) }, 503, `{"error":"unavailable"}`, "", 1, 0, 3},
		{"session elapsed before response", func(p *profileGetPaths, _ *http.Request) { p.config.Now = steppedNow(p.config.Now(), 3, &p.clock) }, 503, `{"error":"unavailable"}`, "", 1, 1, 4},
		{"profile denied", func(p *profileGetPaths, _ *http.Request) { p.err = identity.ForbiddenError{} }, 403, `{"error":"denied"}`, "", 1, 1, -1},
		{"profile unavailable", func(p *profileGetPaths, _ *http.Request) { p.err = errors.New("private profile diagnostic") }, 503, `{"error":"unavailable"}`, "", 1, 1, -1},
		{"profile of another user", func(p *profileGetPaths, _ *http.Request) { p.result.User.ID = "user-b" }, 503, `{"error":"unavailable"}`, "", 1, 1, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProfileGetPaths(t)
			r := p.request()
			tc.mutate(p, r)
			r.RequestURI = r.URL.RequestURI()
			w, body := serveProfile(t, p.handler(t), r)
			if w.Code != tc.status || body != tc.body || w.Header().Get("Allow") != tc.allow || int(p.f.calls.Load()) != tc.session || p.calls != tc.prof || tc.clock >= 0 && p.clock != tc.clock {
				t.Fatalf("status=%d allow=%q session=%d profile=%d clock=%d body=%s", w.Code, w.Header().Get("Allow"), p.f.calls.Load(), p.calls, p.clock, body)
			}
		})
	}
}

func TestProfileGetLimiterFailures(t *testing.T) {
	t.Run("closed", func(t *testing.T) {
		p := newProfileGetPaths(t)
		h := p.handler(t)
		p.config.Rate.Close()
		w, body := serveProfile(t, h, p.request())
		if w.Code != http.StatusServiceUnavailable || body != `{"error":"unavailable"}` || p.calls != 0 {
			t.Fatalf("status=%d calls=%d body=%s", w.Code, p.calls, body)
		}
	})
	t.Run("exhausted", func(t *testing.T) {
		p := newProfileGetPaths(t)
		h := p.handler(t)
		for i := range 1000 {
			w, body := serveProfile(t, h, p.request())
			if w.Code == http.StatusOK {
				continue
			}
			if w.Code != http.StatusTooManyRequests || body != `{"error":"rate_limited"}` || !wholeSecondRetry(w.Header().Get("Retry-After")) || p.calls != i || i == 0 {
				t.Fatalf("request %d: status=%d retry=%q calls=%d body=%s", i, w.Code, w.Header().Get("Retry-After"), p.calls, body)
			}
			return
		}
		t.Fatal("profile read budget never ran out")
	})
}

func TestProfileGetConstructionRefusesMissingOwners(t *testing.T) {
	valid := newProfileGetPaths(t)
	if w, _ := serveProfile(t, valid.handler(t), valid.request()); w.Code != http.StatusOK {
		t.Fatal("unmutated profile configuration did not serve", w.Code)
	}
	for name, mutate := range map[string]func(*sessionhttp.ProfileGetConfig){
		"no profile reader":   func(c *sessionhttp.ProfileGetConfig) { c.Profile = nil },
		"no policy revision":  func(c *sessionhttp.ProfileGetConfig) { c.PolicyRevision = 0 },
		"no clock":            func(c *sessionhttp.ProfileGetConfig) { c.Now = nil },
		"invalid cookie":      func(c *sessionhttp.ProfileGetConfig) { c.Cookie = session.CookiePolicy{} },
		"no duration":         func(c *sessionhttp.ProfileGetConfig) { c.MaximumDuration = 0 },
		"unconfigured tenant": func(c *sessionhttp.ProfileGetConfig) { c.Network.TenantHosts = nil },
	} {
		t.Run(name, func(t *testing.T) {
			p := newProfileGetPaths(t)
			mutate(&p.config)
			if feature, err := sessionhttp.NewProfileGetFeature(p.config); err == nil || len(feature.Operations()) != 0 {
				t.Fatal("invalid profile configuration constructed a feature", err)
			}
		})
	}
}
