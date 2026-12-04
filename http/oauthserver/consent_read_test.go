package oauthserverhttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

const consentReadFixtureID = "AAAAAAAAAAAAAAAAAAAAAQ"

// Only the native read port is substituted. Session authentication, trusted
// transport, shared safe admission, routing and response schemas remain real.
type consentReadOwner struct {
	get         oauth.ConsentGetRequest
	list        oauth.ConsentListRequest
	getResult   oauth.ConsentGetResult
	listResult  oauth.ConsentListResult
	gets, lists int
	err         error
	unbounded   bool
}

func (s *consentReadOwner) ConsentGet(ctx context.Context, in oauth.ConsentGetRequest) (oauth.ConsentGetResult, error) {
	s.gets++
	s.get = in
	_, bounded := ctx.Deadline()
	s.unbounded = s.unbounded || !bounded
	return s.getResult, s.err
}

func (s *consentReadOwner) ConsentList(ctx context.Context, in oauth.ConsentListRequest) (oauth.ConsentListResult, error) {
	s.lists++
	s.list = in
	_, bounded := ctx.Deadline()
	s.unbounded = s.unbounded || !bounded
	return s.listResult, s.err
}

type consentReadFixture struct {
	config  ConsentReadConfig
	owner   *consentReadOwner
	reader  *humanSessionReader
	browser string
}

func newConsentReadFixture(t *testing.T) consentReadFixture {
	t.Helper()
	c, human, store, reader, browser, _ := humanAuthorizationFixture(t)
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{
		Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: store.clock,
		MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key},
	})
	if err != nil {
		t.Fatal(err)
	}
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
		Shared: c.Rate.Shared, Namespace: "consent-read-test", Now: c.Now, MaximumDuration: time.Second,
		EmergencyMaximumKeys: 32, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	consent, err := oauth.NewConsent(oauth.ConsentSpec{
		ID: consentReadFixtureID, ClientID: "web-client", Version: 7,
		Scopes: []string{"identity:read"}, GrantedAt: c.Now().Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	page, err := oauth.NewConsentListPage([]oauth.Consent{consent})
	if err != nil {
		t.Fatal(err)
	}
	next, err := oauth.ParseCursor("native-next-page")
	if err != nil {
		t.Fatal(err)
	}
	owner := &consentReadOwner{getResult: oauth.ConsentGetResult{Consent: consent}, listResult: oauth.ConsentListResult{Page: page, NextCursor: next}}
	return consentReadFixture{config: ConsentReadConfig{
		Native: owner, Sessions: sessions, SessionCookie: human.SessionCookie, Network: c.Network,
		Origin: "https://issuer.example", TenantID: "tenant", SafeRate: rate, Now: c.Now, MaximumDuration: c.MaximumDuration,
	}, owner: owner, reader: reader, browser: browser}
}

func (f consentReadFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	ops, err := NewConsentReadOperations(f.config)
	if err != nil {
		t.Fatal("cannot select own-consent reads", err)
	}
	h, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{
		Network: f.config.Network, HandlerTimeout: f.config.MaximumDuration,
		Document: identityhttp.DocumentConfig{Title: "Own consent", Version: "1"},
	}, ops, nil)
	if err != nil {
		t.Fatal("own-consent reads did not compose with the real router and OpenAPI", err)
	}
	if f.owner.gets != 0 || f.owner.lists != 0 {
		t.Fatal("construction performed a native read")
	}
	return h, document
}

func (f consentReadFixture) request(target string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.Host, r.RemoteAddr, r.TLS = "issuer.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.AddCookie(&http.Cookie{Name: "__Host-session", Value: f.browser})
	return r
}

func consentReadResponse(t *testing.T, h http.Handler, r *http.Request, status int, want map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("own-consent read status = %d, want %d", w.Code, status)
	}
	if w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("own-consent read enabled caching or changed browser cookies")
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal("own-consent read did not return JSON", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("own-consent read did not preserve the exact safe projection")
	}
	return w
}

func consentReadSchemaResponse(t *testing.T, document identityhttp.OpenAPIDocument, path string, w *httptest.ResponseRecorder) {
	t.Helper()
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	schema := parsed.Raw()
	for _, name := range []string{"paths", path, "get", "responses", strconv.Itoa(w.Code), "content", "application/json", "schema"} {
		var found bool
		schema, found = schema.Lookup(name)
		if !found {
			t.Fatal("actual own-consent response has no declared schema", name)
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(w.Body.Bytes()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
	if err != nil || !report.Valid() {
		t.Fatal("actual own-consent response differs from the exported OpenAPI", err)
	}
}

func consentReadExpectedProjection(f consentReadFixture) map[string]any {
	c := f.owner.getResult.Consent
	return map[string]any{
		"id": c.ID(), "clientID": c.ClientID(), "version": float64(c.Version()),
		"scopes": []any{"identity:read"}, "grantedAt": c.GrantedAt().UTC().Format(time.RFC3339Nano),
	}
}

func TestConsentReadHTTPPointPreservesOriginalCookieAndSafeProjection(t *testing.T) {
	f := newConsentReadFixture(t)
	h, document := f.router(t)
	before := f.reader.observed
	const path = "/v1/oauth-server/consent-get"
	w := consentReadResponse(t, h, f.request(path+"?consentID="+consentReadFixtureID), http.StatusOK,
		map[string]any{"consent": consentReadExpectedProjection(f)})
	input := f.owner.get.Consent.Input()
	if f.owner.gets != 1 || f.owner.lists != 0 || f.owner.unbounded ||
		input.Operation != oauth.ConsentRead || input.TenantID != "tenant" || input.Session.Token() != f.browser ||
		input.ID != consentReadFixtureID || input.Limit != 0 || input.Cursor.String() != "" ||
		input.Version != 0 || input.Origin != "" || input.Network != "" || input.CSRF != (session.CSRFToken{}) {
		t.Fatal("native point read lost the original bounded session, tenant or exact selector")
	}
	if f.reader.observed != before {
		t.Fatal("point read renewed or changed the original session")
	}
	consentReadSchemaResponse(t, document, path, w)
}

func TestConsentReadHTTPListPreservesBoundedNativePagination(t *testing.T) {
	for _, tc := range []struct {
		name, query, cursor string
		limit               uint16
	}{
		{"first page", "limit=1", "", 1},
		{"continuation", "limit=1&cursor=native-current-page", "native-current-page", 1},
		{"maximum page", "limit=64", "", 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newConsentReadFixture(t)
			h, document := f.router(t)
			before := f.reader.observed
			const path = "/v1/oauth-server/consent-list"
			want := map[string]any{"page": []any{consentReadExpectedProjection(f)}, "nextCursor": "native-next-page"}
			if tc.limit == 64 {
				f.owner.listResult.NextCursor = oauth.Cursor{}
				delete(want, "nextCursor")
			}
			w := consentReadResponse(t, h, f.request(path+"?"+tc.query), http.StatusOK,
				want)
			input := f.owner.list.Consent.Input()
			if f.owner.lists != 1 || f.owner.gets != 0 || f.owner.unbounded ||
				input.Operation != oauth.ConsentEnumerate || input.TenantID != "tenant" || input.Session.Token() != f.browser ||
				input.Limit != tc.limit || input.Cursor.String() != tc.cursor || input.ID != "" ||
				input.Version != 0 || input.Origin != "" || input.Network != "" || input.CSRF != (session.CSRFToken{}) {
				t.Fatal("native list lost the original bounded session, tenant, limit or cursor")
			}
			if f.reader.observed != before {
				t.Fatal("list read renewed or changed the original session")
			}
			consentReadSchemaResponse(t, document, path, w)
		})
	}
}

func TestConsentReadHTTPEmptyFinalPageIsAnArrayWithoutCursor(t *testing.T) {
	f := newConsentReadFixture(t)
	page, err := oauth.NewConsentListPage(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.owner.listResult = oauth.ConsentListResult{Page: page}
	h, document := f.router(t)
	const path = "/v1/oauth-server/consent-list"
	w := consentReadResponse(t, h, f.request(path+"?limit=1"), http.StatusOK, map[string]any{"page": []any{}})
	consentReadSchemaResponse(t, document, path, w)
}

func TestConsentReadHTTPRequiresCurrentHostSession(t *testing.T) {
	for _, path := range []string{"/v1/oauth-server/consent-get?consentID=" + consentReadFixtureID, "/v1/oauth-server/consent-list?limit=1"} {
		for _, state := range []string{"missing", "inactive"} {
			t.Run(path+"/"+state, func(t *testing.T) {
				f := newConsentReadFixture(t)
				h, document := f.router(t)
				r := f.request(path)
				if state == "missing" {
					r.Header.Del("Cookie")
				} else {
					f.reader.observed.Active = false
				}
				w := consentReadResponse(t, h, r, http.StatusForbidden, map[string]any{"error": "authorization_denied"})
				if f.owner.gets != 0 || f.owner.lists != 0 {
					t.Fatal("unauthenticated browser reached the native consent reader")
				}
				consentReadSchemaResponse(t, document, r.URL.Path, w)
			})
		}
	}
}

func TestConsentReadHTTPValidatesRequiredSelectorsAndPageBounds(t *testing.T) {
	for _, target := range []string{
		"/v1/oauth-server/consent-get",
		"/v1/oauth-server/consent-list",
		"/v1/oauth-server/consent-list?limit=0",
		"/v1/oauth-server/consent-list?limit=65",
		"/v1/oauth-server/consent-list?limit=1&cursor=",
	} {
		t.Run(target, func(t *testing.T) {
			f := newConsentReadFixture(t)
			h, document := f.router(t)
			r := f.request(target)
			w := consentReadResponse(t, h, r, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			if f.owner.gets != 0 || f.owner.lists != 0 {
				t.Fatal("incomplete or out-of-range query reached the native consent reader")
			}
			consentReadSchemaResponse(t, document, r.URL.Path, w)
		})
	}
}

func TestConsentReadHTTPNativeDenialWithholdsTheProjection(t *testing.T) {
	for _, target := range []string{"/v1/oauth-server/consent-get?consentID=" + consentReadFixtureID, "/v1/oauth-server/consent-list?limit=1"} {
		t.Run(target, func(t *testing.T) {
			f := newConsentReadFixture(t)
			h, document := f.router(t)
			for i, denial := range []error{oauth.ErrAccessDenied, oauth.ErrInvalidClient, oauth.ErrInvalidGrant} {
				f.owner.err = denial
				r := f.request(target)
				w := consentReadResponse(t, h, r, http.StatusForbidden, map[string]any{"error": "authorization_denied"})
				if f.owner.gets+f.owner.lists != i+1 || f.owner.unbounded || w.Header().Get("WWW-Authenticate") != "" {
					t.Fatal("native denial did not preserve the bounded session-only read")
				}
				consentReadSchemaResponse(t, document, r.URL.Path, w)
			}
		})
	}
}

func TestConsentReadHTTPRouterDenialsMatchOpenAPI(t *testing.T) {
	const path = "/v1/oauth-server/consent-list"
	f := newConsentReadFixture(t)
	h, document := f.router(t)
	plain := f.request(path + "?limit=1")
	plain.TLS = nil
	response := consentReadResponse(t, h, plain, http.StatusForbidden, map[string]any{"error": "https_required"})
	consentReadSchemaResponse(t, document, path, response)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response = consentReadResponse(t, h, f.request(path+"?limit=1").WithContext(ctx), http.StatusServiceUnavailable, map[string]any{"error": "unavailable"})
	consentReadSchemaResponse(t, document, path, response)
	if f.owner.gets != 0 || f.owner.lists != 0 {
		t.Fatal("router denial reached the native consent owner")
	}
}
