package oauthserverhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
)

const clientReadFixtureID = "managed.AAAAAAAAAAAAAAAAAAAAAQ"

// Only the native management port is substituted. Original-cookie session
// authentication, rate admission, routing and response schemas remain real.
type clientReadOwner struct {
	get, list   oauth.ClientReadRequest
	client      oauth.Client
	page        oauth.ClientListPage
	next        oauth.Cursor
	err         error
	gets, lists int
	unbounded   bool
}

func (s *clientReadOwner) ClientGet(ctx context.Context, in oauth.ClientReadRequest) (oauth.ClientGetResult, error) {
	s.gets++
	s.get = in
	_, bounded := ctx.Deadline()
	s.unbounded = s.unbounded || !bounded
	return oauth.ClientGetResult{Client: s.client}, s.err
}

func (s *clientReadOwner) ClientList(ctx context.Context, in oauth.ClientReadRequest) (oauth.ClientListResult, error) {
	s.lists++
	s.list = in
	_, bounded := ctx.Deadline()
	s.unbounded = s.unbounded || !bounded
	return oauth.ClientListResult{Page: s.page, NextCursor: s.next}, s.err
}

type clientReadFixture struct {
	config ClientReadConfig
	native *clientReadOwner
	base   consentReadFixture
}

func newClientReadFixture(t *testing.T) clientReadFixture {
	t.Helper()
	f := newConsentReadFixture(t)
	owner, err := oauth.NewPlatformOwner("platform")
	if err != nil {
		t.Fatal(err)
	}
	client := oauth.Client{ID: clientReadFixtureID, Owner: owner, Version: 7,
		AuthenticationMethod: "client_secret_basic", Resource: "https://api.example",
		Redirects: []string{"https://client.example/cb"}, Scopes: []string{"identity:read"}}
	page, err := oauth.NewClientListPage([]oauth.Client{client})
	if err != nil {
		t.Fatal(err)
	}
	native := &clientReadOwner{client: client, page: page}
	return clientReadFixture{config: ClientReadConfig{
		Native: native, Owner: owner, Sessions: f.config.Sessions, SessionCookie: f.config.SessionCookie,
		Network: f.config.Network, Origin: f.config.Origin, TenantID: f.config.TenantID,
		SafeRate: f.config.SafeRate, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration,
	}, native: native, base: f}
}

func (f clientReadFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	ops, err := NewClientReadOperations(f.config)
	if err != nil {
		t.Fatal("private client reads cannot be selected", err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network,
		HandlerTimeout: f.config.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Private clients", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("private reads do not compose with the real router", err)
	}
	if f.native.gets+f.native.lists != 0 {
		t.Fatal("construction accessed the native owner")
	}
	return h, doc
}

func clientReadExpectedProjection(f clientReadFixture) map[string]any {
	c := f.native.client
	return map[string]any{"id": c.ID, "owner": map[string]any{"platformID": "platform"}, "version": float64(7),
		"public": false, "authenticationMethod": "client_secret_basic", "resource": c.Resource,
		"deviceAuthorization": false, "humanCodeExchange": false, "apiKeyExchange": false,
		"redirects": []any{"https://client.example/cb"}, "scopes": []any{"identity:read"}, "postLogoutRedirects": []any{}}
}

func TestClientReadHTTPOriginalCookieAndExactPrivateProjection(t *testing.T) {
	f := newClientReadFixture(t)
	h, doc := f.router(t)
	before := f.base.reader.observed
	const path = "/v1/oauth-server/client-get"
	w := consentReadResponse(t, h, f.base.request(path+"?clientID="+clientReadFixtureID), 200,
		map[string]any{"client": clientReadExpectedProjection(f)})
	in := f.native.get
	if f.native.gets != 1 || f.native.lists != 0 || f.native.unbounded || in.Owner != f.config.Owner ||
		in.TenantID != f.config.TenantID || in.Session.Token() != f.base.browser || in.ClientID != clientReadFixtureID || in.Limit != 0 || in.Cursor.String() != "" {
		t.Fatal("private read lost original cookie custody or exact deployment bounds")
	}
	if f.base.reader.observed != before {
		t.Fatal("private read renewed the original session")
	}
	consentReadSchemaResponse(t, doc, path, w)
}

func TestClientReadHTTPBoundedOpaqueNativePagination(t *testing.T) {
	for _, limit := range []uint16{1, 100} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			f := newClientReadFixture(t)
			f.native.next, _ = oauth.ParseCursor("native.sealed.next")
			h, doc := f.router(t)
			const path = "/v1/oauth-server/client-list"
			w := consentReadResponse(t, h, f.base.request(fmt.Sprintf("%s?limit=%d&cursor=native.sealed.original", path, limit)), 200,
				map[string]any{"page": []any{clientReadExpectedProjection(f)}, "nextCursor": "native.sealed.next"})
			in := f.native.list
			if f.native.lists != 1 || f.native.gets != 0 || f.native.unbounded || in.Owner != f.config.Owner ||
				in.TenantID != f.config.TenantID || in.Session.Token() != f.base.browser || in.ClientID != "" || in.Limit != limit || in.Cursor.String() != "native.sealed.original" {
				t.Fatal("native scoped cursor or bounded selection changed in transport")
			}
			consentReadSchemaResponse(t, doc, path, w)
		})
	}
}

func TestClientReadHTTPEmptyPageIsAnArray(t *testing.T) {
	f := newClientReadFixture(t)
	f.native.page, _ = oauth.NewClientListPage(nil)
	h, doc := f.router(t)
	const path = "/v1/oauth-server/client-list"
	w := consentReadResponse(t, h, f.base.request(path+"?limit=1"), 200, map[string]any{"page": []any{}})
	consentReadSchemaResponse(t, doc, path, w)
}

func TestClientReadHTTPExplicitSelectedPolicyMetadata(t *testing.T) {
	for _, profile := range []string{"public", "pairwise", "workload"} {
		t.Run(profile, func(t *testing.T) {
			f := newClientReadFixture(t)
			want := clientReadExpectedProjection(f)
			switch profile {
			case "public":
				f.native.client.Public = true
				f.native.client.AuthenticationMethod = "none"
				want["public"], want["authenticationMethod"] = true, "none"
			case "pairwise":
				registration, err := oauth.NewOIDCSubjectRegistration("pairwise", "client.example", "subject-policy", 2)
				if err != nil {
					t.Fatal(err)
				}
				f.native.client.SubjectRegistration = &registration
				f.native.client.Scopes = []string{"openid"}
				want["scopes"] = []any{"openid"}
				want["subjectRegistration"] = map[string]any{"subjectType": "pairwise", "sectorHost": "client.example", "sectorIdentifierURI": "", "policyID": "subject-policy", "policyVersion": float64(2)}
			case "workload":
				workload, err := oauth.NewWorkload("tenant", "machine", 1250*time.Millisecond)
				if err != nil {
					t.Fatal(err)
				}
				f.native.client.Workload = workload
				f.native.client.Redirects = nil
				want["redirects"] = []any{}
				want["workload"] = map[string]any{"tenantID": "tenant", "id": "machine", "accessTTLSeconds": 1.25}
			}
			h, doc := f.router(t)
			const path = "/v1/oauth-server/client-get"
			w := consentReadResponse(t, h, f.base.request(path+"?clientID="+clientReadFixtureID), 200, map[string]any{"client": want})
			consentReadSchemaResponse(t, doc, path, w)
		})
	}
}

func TestClientReadHTTPInvalidWireNeverReachesNativeOwner(t *testing.T) {
	for _, query := range []string{"", "limit=0", "limit=101", "limit=01", "limit=+1", "limit=1&cursor=", "limit=1&owner=foreign", "limit=1&limit=1", "limit=1&clientID=" + clientReadFixtureID, "limit=1&cursor=" + strings.Repeat("a", 513)} {
		t.Run(query, func(t *testing.T) {
			f := newClientReadFixture(t)
			h, _ := f.router(t)
			consentReadResponse(t, h, f.base.request("/v1/oauth-server/client-list?"+query), 400, map[string]any{"error": "invalid_request"})
			if f.native.gets+f.native.lists != 0 {
				t.Fatal("invalid query reached native authority")
			}
		})
	}
	for _, query := range []string{"", "clientID=static-client", "clientID=managed.bad", "clientID=" + clientReadFixtureID + "&owner=foreign", "clientID=" + clientReadFixtureID + "&clientID=" + clientReadFixtureID} {
		t.Run(query, func(t *testing.T) {
			f := newClientReadFixture(t)
			h, _ := f.router(t)
			consentReadResponse(t, h, f.base.request("/v1/oauth-server/client-get?"+query), 400, map[string]any{"error": "invalid_request"})
			if f.native.gets != 0 {
				t.Fatal("invalid selector reached native authority")
			}
		})
	}
}

func TestClientReadHTTPRequiresCurrentOriginalHostSession(t *testing.T) {
	for _, state := range []string{"missing", "inactive", "authorization", "csrf", "idempotency", "body", "foreign-host"} {
		t.Run(state, func(t *testing.T) {
			f := newClientReadFixture(t)
			h, _ := f.router(t)
			r := f.base.request("/v1/oauth-server/client-get?clientID=" + clientReadFixtureID)
			status, code := 400, "invalid_request"
			switch state {
			case "missing":
				r.Header.Del("Cookie")
				status, code = 403, "authorization_denied"
			case "inactive":
				f.base.reader.observed.Active = false
				status, code = 403, "authorization_denied"
			case "authorization":
				r.Header.Set("Authorization", "Bearer alternative")
			case "csrf":
				r.Header.Set("X-CSRF-Token", "alternative")
			case "idempotency":
				r.Header.Set("Idempotency-Key", "alternative")
			case "body":
				r.Body = http.NoBody
				r.ContentLength = 1
			case "foreign-host":
				r.Host = "foreign.example"
				status, code = 421, "misdirected_request"
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != status || !strings.Contains(w.Body.String(), code) || f.native.gets != 0 {
				t.Fatal("invalid credentials or transport reached native read", w.Code)
			}
		})
	}
}

func TestClientReadHTTPNormalizesNativeErrorsWithoutProjection(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{oauth.ErrAccessDenied, 403, "authorization_denied"}, {oauth.ErrInvalidClient, 403, "authorization_denied"},
		{oauth.ErrInvalidRequest, 400, "invalid_request"}, {errors.New("private underlying details"), 503, "temporarily_unavailable"},
	} {
		for _, target := range []string{"/v1/oauth-server/client-get?clientID=" + clientReadFixtureID, "/v1/oauth-server/client-list?limit=1"} {
			t.Run(fmt.Sprint(tc.status)+target, func(t *testing.T) {
				f := newClientReadFixture(t)
				f.native.err = tc.err
				h, doc := f.router(t)
				w := consentReadResponse(t, h, f.base.request(target), tc.status, map[string]any{"error": tc.code})
				if f.native.gets+f.native.lists != 1 || w.Header().Get("WWW-Authenticate") != "" {
					t.Fatal("native denial was not session-only")
				}
				consentReadSchemaResponse(t, doc, strings.Split(target, "?")[0], w)
			})
		}
	}
}

func TestClientReadHTTPWithholdsExpiredOrInconsistentResult(t *testing.T) {
	for _, state := range []string{"expired", "different-client", "foreign-owner", "over-limit"} {
		t.Run(state, func(t *testing.T) {
			f := newClientReadFixture(t)
			target := "/v1/oauth-server/client-get?clientID=" + clientReadFixtureID
			switch state {
			case "expired":
				now := f.config.Now()
				f.config.Now = func() time.Time {
					if f.native.gets != 0 {
						return now.Add(time.Hour)
					}
					return now
				}
			case "different-client":
				f.native.client.ID = "managed.BAAAAAAAAAAAAAAAAAAAAQ"
			case "foreign-owner":
				f.native.client.Owner, _ = oauth.NewPlatformOwner("foreign")
			case "over-limit":
				other := f.native.client
				other.ID = "managed.BAAAAAAAAAAAAAAAAAAAAQ"
				f.native.page, _ = oauth.NewClientListPage([]oauth.Client{f.native.client, other})
				target = "/v1/oauth-server/client-list?limit=1"
			}
			h, _ := f.router(t)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, f.base.request(target))
			if w.Code == 200 || strings.Contains(w.Body.String(), clientReadFixtureID) {
				t.Fatal("expired or inconsistent metadata escaped")
			}
		})
	}
}

func TestClientReadHTTPConstructorRequiresExplicitCompleteSelection(t *testing.T) {
	for _, change := range []func(*ClientReadConfig){
		func(c *ClientReadConfig) { c.Native = nil }, func(c *ClientReadConfig) { c.Native = (*clientReadOwner)(nil) },
		func(c *ClientReadConfig) { c.Owner = oauth.Owner{} }, func(c *ClientReadConfig) { c.TenantID = "foreign" },
		func(c *ClientReadConfig) { c.Sessions = nil }, func(c *ClientReadConfig) { c.SafeRate = nil },
		func(c *ClientReadConfig) { c.Now = nil }, func(c *ClientReadConfig) { c.MaximumDuration = 0 },
	} {
		f := newClientReadFixture(t)
		change(&f.config)
		if ops, err := NewClientReadOperations(f.config); err == nil || len(ops) != 0 {
			t.Fatal("incomplete selection exposed partial operations")
		}
	}
	f := newClientReadFixture(t)
	if _, err := json.Marshal(f.config); err == nil {
		t.Fatal("configuration serialized borrowed custody")
	}
	if strings.Contains(fmt.Sprintf("%+v", f.config), f.base.browser) {
		t.Fatal("configuration disclosed session custody")
	}
}
