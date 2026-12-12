package ssohttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

type inventoryTestOwner struct {
	t                   *testing.T
	cookie              string
	provider            sso.Provider
	page                sso.ProviderListResult
	err                 error
	after               func()
	getCalls, listCalls int
	listRequest         ProviderInventoryListRequest
}

func (o *inventoryTestOwner) check(ctx context.Context, b ProviderInventoryBrowser) {
	o.t.Helper()
	if _, ok := ctx.Deadline(); !ok || b.TenantID != testTenant || b.Network.String() != "192.0.2.17" || b.Cookie.Token() != o.cookie {
		o.t.Fatal("native owner lost bounded original browser custody")
	}
	if o.after != nil {
		o.after()
	}
}

func (o *inventoryTestOwner) GetProvider(ctx context.Context, b ProviderInventoryBrowser, id sso.ProviderID) (sso.ProviderGetResult, error) {
	o.check(ctx, b)
	o.getCalls++
	if id == "" {
		o.t.Fatal("empty provider selector")
	}
	return sso.ProviderGetResult{Provider: o.provider}, o.err
}

func (o *inventoryTestOwner) ListProviders(ctx context.Context, b ProviderInventoryBrowser, r ProviderInventoryListRequest) (sso.ProviderListResult, error) {
	o.check(ctx, b)
	o.listCalls++
	o.listRequest = r
	return o.page, o.err
}

func inventoryFixture(t *testing.T) (ProviderInventoryConfig, *inventoryTestOwner, func(string) *http.Request) {
	t.Helper()
	d, _, _, cookie, _ := directoryHTTPFixture(t)
	p := sso.Provider{ID: "configured-provider", OrganizationID: "trusted-org", Protocol: "oidc", Version: 3, MappingVersion: 2, EnforcementVersion: 1, VerifiedDomains: []string{"example.test"}}
	o := &inventoryTestOwner{t: t, cookie: cookie, provider: p, page: sso.ProviderListResult{Providers: []sso.Provider{p}, NextCursor: "configured-provider"}}
	c := ProviderInventoryConfig{Network: d.Network, Cookie: d.Cookie, Sessions: d.Sessions, SafeRate: d.SafeRate, Owner: o, TrustedOrganizationID: "trusted-org", Now: d.Now, MaximumDuration: time.Second}
	request := func(target string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.Host, r.TLS, r.RemoteAddr = "tenant.example", &tls.ConnectionState{}, "192.0.2.17:32100"
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: cookie})
		return r
	}
	return c, o, request
}

func inventoryRouter(t *testing.T, c ProviderInventoryConfig, selected bool) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	services := identityhttp.FeatureServices{}
	if selected {
		feature, err := NewProviderInventoryFeature(c)
		if err != nil {
			t.Fatal(err)
		}
		services.Features = []identityhttp.Feature{feature}
	}
	ops, err := identityhttp.NewOperationDescriptors(services)
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h, doc
}

func TestProviderInventorySafeReadWireAndExactCustody(t *testing.T) {
	c, o, request := inventoryFixture(t)
	h, doc := inventoryRouter(t, c, true)
	off, absent := inventoryRouter(t, c, false)
	w := httptest.NewRecorder()
	off.ServeHTTP(w, request("/v1/sso/provider/get?providerID=configured-provider"))
	if w.Code != 404 || strings.Contains(string(absent.JSON()), "/v1/sso/provider/get") {
		t.Fatal("inventory not opt-in")
	}
	for _, sample := range []struct{ path, want string }{
		{"/v1/sso/provider/get?providerID=configured-provider", `{"provider":{"id":"configured-provider","organizationID":"trusted-org","protocol":"oidc","version":3,"enabled":false,"verifiedDomains":["example.test"],"mappingVersion":2,"enforcementVersion":1}}`},
		{"/v1/sso/provider/list?organizationID=trusted-org&limit=1&cursor=original-cursor", `{"page":[{"id":"configured-provider","organizationID":"trusted-org","protocol":"oidc","version":3,"enabled":false,"verifiedDomains":["example.test"],"mappingVersion":2,"enforcementVersion":1}],"nextCursor":"configured-provider"}`},
	} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, request(sample.path))
		if w.Code != 200 || strings.TrimSpace(w.Body.String()) != sample.want {
			t.Fatalf("read status=%d body=%s", w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || strings.Contains(w.Body.String(), o.cookie) || strings.Contains(w.Body.String(), "padding") {
			t.Fatal("unsafe response")
		}
	}
	if o.getCalls != 1 || o.listCalls != 1 || o.listRequest.OrganizationID != "trusted-org" || o.listRequest.Cursor != "original-cursor" || o.listRequest.Limit != 1 {
		t.Fatal("selectors were not preserved")
	}
	var document map[string]any
	if json.Unmarshal(doc.JSON(), &document) != nil {
		t.Fatal("invalid OpenAPI")
	}
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/v1/sso/provider/get", "/v1/sso/provider/list"} {
		op := paths[path].(map[string]any)["get"].(map[string]any)
		if op["requestBody"] != nil {
			t.Fatal("GET advertises body")
		}
		for _, p := range op["parameters"].([]any) {
			if p.(map[string]any)["in"] != "query" {
				t.Fatal("GET advertises key or CSRF")
			}
		}
	}
}

func TestProviderInventoryRejectsNoncanonicalReadsBeforeNativeWork(t *testing.T) {
	for _, sample := range []struct {
		name, target string
		mutate       func(*http.Request)
		status       int
	}{
		{"missing", "/v1/sso/provider/get", nil, 400},
		{"duplicate", "/v1/sso/provider/get?providerID=a&providerID=b", nil, 400},
		{"folded-duplicate", "/v1/sso/provider/get?providerID=a&ProviderID=b", nil, 400},
		{"unknown", "/v1/sso/provider/get?providerID=a&organizationID=trusted-org", nil, 400},
		{"long-id", "/v1/sso/provider/get?providerID=" + strings.Repeat("a", 129), nil, 400},
		{"id-space", "/v1/sso/provider/get?providerID=a+b", nil, 400},
		{"org-required", "/v1/sso/provider/list?limit=1", nil, 400},
		{"org-override", "/v1/sso/provider/list?organizationID=other&limit=1", nil, 403},
		{"zero-limit", "/v1/sso/provider/list?organizationID=trusted-org&limit=0", nil, 400},
		{"large-limit", "/v1/sso/provider/list?organizationID=trusted-org&limit=101", nil, 400},
		{"missing-limit", "/v1/sso/provider/list?organizationID=trusted-org", nil, 400},
		{"long-cursor", "/v1/sso/provider/list?organizationID=trusted-org&limit=1&cursor=" + strings.Repeat("a", 513), nil, 400},
		{"key", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.Header.Set("Idempotency-Key", "no") }, 400},
		{"bearer", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.Header.Set("Authorization", "Bearer no") }, 400},
		{"csrf", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.Header.Set("X-CSRF-Token", "no") }, 400},
		{"body", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("{}")); r.ContentLength = 2 }, 400},
		{"trailer", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.Trailer = http.Header{"X-Other": []string{"x"}} }, 400},
		{"trailer-header", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.Header.Set("Trailer", "X-Other") }, 400},
		{"transfer-encoding", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, 400},
		{"content-type", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, 400},
		{"query-key", "/v1/sso/provider/get?providerID=a&IdempotencyKey=no", nil, 400},
		{"query-bearer", "/v1/sso/provider/get?providerID=a&access_token=no", nil, 400},
		{"malformed-query", "/v1/sso/provider/get?providerID=%xx", nil, 400},
		{"list-unknown", "/v1/sso/provider/list?organizationID=trusted-org&limit=1&actor=other", nil, 400},
		{"list-duplicate-limit", "/v1/sso/provider/list?organizationID=trusted-org&limit=1&LIMIT=2", nil, 400},
		{"limit-overflow", "/v1/sso/provider/list?organizationID=trusted-org&limit=4294967296", nil, 400},
		{"force-query", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		{"no-cookie", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"foreign-origin", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"public-host", "/v1/sso/provider/get?providerID=a", func(r *http.Request) { r.Host = "public.example" }, 403},
	} {
		t.Run(sample.name, func(t *testing.T) {
			c, o, request := inventoryFixture(t)
			h, _ := inventoryRouter(t, c, true)
			r := request(sample.target)
			if sample.mutate != nil {
				sample.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != sample.status || o.getCalls+o.listCalls != 0 {
				t.Fatalf("status=%d native=%d: %s", w.Code, o.getCalls+o.listCalls, w.Body.String())
			}
		})
	}
}

func TestProviderInventoryPreservesPublicBoundsAndEmptyPage(t *testing.T) {
	c, o, request := inventoryFixture(t)
	h, _ := inventoryRouter(t, c, true)
	o.provider.ID = strings.Repeat("a", 128)
	o.provider.Version = math.MaxUint64
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/v1/sso/provider/get?providerID="+o.provider.ID))
	if w.Code != 200 {
		t.Fatal("rejected public provider/version bound", w.Code, w.Body.String())
	}
	o.page = sso.ProviderListResult{}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request("/v1/sso/provider/list?organizationID=trusted-org&limit=100&cursor="+url.QueryEscape(strings.Repeat("c", 512))))
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"page":[]}` || len(o.listRequest.Cursor) != 512 || o.listRequest.Limit != 100 {
		t.Fatal("public cursor/page bounds changed", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request("/v1/sso/provider/list?organizationID=trusted-org&limit=01&cursor="+url.QueryEscape(strings.Repeat("é", 256))))
	if w.Code != 200 || o.listRequest.Cursor != sso.ProviderID(strings.Repeat("é", 256)) || o.listRequest.Limit != 1 {
		t.Fatal("opaque cursor was normalized or valid numeric limit rejected", w.Code)
	}
}

func TestProviderInventoryRejectsMalformedPagesWithoutPartialDisclosure(t *testing.T) {
	for _, sample := range []struct {
		name   string
		change func(*inventoryTestOwner)
	}{
		{"too-many", func(o *inventoryTestOwner) { o.page.Providers = append(o.page.Providers, o.provider) }},
		{"wrong-organization", func(o *inventoryTestOwner) { o.page.Providers[0].OrganizationID = "other" }},
		{"oversized-cursor", func(o *inventoryTestOwner) { o.page.NextCursor = sso.ProviderID(strings.Repeat("c", 513)) }},
		{"invalid-utf8-cursor", func(o *inventoryTestOwner) { o.page.NextCursor = sso.ProviderID("\xff") }},
		{"duplicate-provider", func(o *inventoryTestOwner) { o.page.Providers = append(o.page.Providers, o.provider) }},
	} {
		t.Run(sample.name, func(t *testing.T) {
			c, o, request := inventoryFixture(t)
			sample.change(o)
			h, _ := inventoryRouter(t, c, true)
			limit := "1"
			if sample.name == "duplicate-provider" {
				limit = "2"
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request("/v1/sso/provider/list?organizationID=trusted-org&limit="+limit))
			if w.Code != 503 || strings.Contains(w.Body.String(), "page") || strings.Contains(w.Body.String(), "configured-provider") {
				t.Fatal("malformed page escaped as partial success", w.Code, w.Body.String())
			}
		})
	}
}

func TestProviderInventoryCompleteMaximumPageIsNotTruncated(t *testing.T) {
	c, o, request := inventoryFixture(t)
	domains := make([]string, 128)
	for i := range domains {
		prefix := fmt.Sprintf("domain%03d", i)
		domains[i] = prefix + strings.Repeat("a", 63-len(prefix)) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	}
	o.page.Providers = make([]sso.Provider, 100)
	for i := range o.page.Providers {
		p := o.provider
		p.ID = fmt.Sprintf("provider%03d", i)
		p.VerifiedDomains = domains
		o.page.Providers[i] = p
	}
	o.page.NextCursor = "provider099"
	h, _ := inventoryRouter(t, c, true)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/v1/sso/provider/list?organizationID=trusted-org&limit=100"))
	var got struct {
		Page []struct {
			VerifiedDomains []string `json:"verifiedDomains"`
		} `json:"page"`
		NextCursor string `json:"nextCursor"`
	}
	if w.Code != 200 || w.Body.Len() > providerInventoryMaximumResponse || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Page) != 100 || got.NextCursor != "provider099" {
		t.Fatal("maximum complete page failed or exceeded its response bound", w.Code, w.Body.Len())
	}
	for _, provider := range got.Page {
		if len(provider.VerifiedDomains) != 128 || provider.VerifiedDomains[127] != domains[127] {
			t.Fatal("maximum domain set was truncated")
		}
	}
}

func TestProviderInventoryFailsClosedOnNativeFailureAndMalformedProjection(t *testing.T) {
	for _, sample := range []struct {
		name   string
		change func(*inventoryTestOwner)
		status int
	}{
		{"denied", func(o *inventoryTestOwner) { o.err = sso.ErrForbidden }, 403},
		{"unavailable", func(o *inventoryTestOwner) { o.err = errors.New("private native failure") }, 503},
		{"wrong-provider", func(o *inventoryTestOwner) { o.provider.ID = "other" }, 503},
		{"wrong-org", func(o *inventoryTestOwner) { o.provider.OrganizationID = "other" }, 503},
		{"zero-version", func(o *inventoryTestOwner) { o.provider.Version = 0 }, 503},
		{"zero-mapping", func(o *inventoryTestOwner) { o.provider.MappingVersion = 0 }, 503},
		{"zero-enforcement", func(o *inventoryTestOwner) { o.provider.EnforcementVersion = 0 }, 503},
		{"protocol", func(o *inventoryTestOwner) { o.provider.Protocol = "other" }, 503},
		{"bad-domain", func(o *inventoryTestOwner) { o.provider.VerifiedDomains = []string{"NOT A DOMAIN"} }, 503},
	} {
		t.Run(sample.name, func(t *testing.T) {
			c, o, request := inventoryFixture(t)
			sample.change(o)
			h, _ := inventoryRouter(t, c, true)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request("/v1/sso/provider/get?providerID=configured-provider"))
			if w.Code != sample.status || strings.Contains(w.Body.String(), "provider") || strings.Contains(w.Body.String(), "private") {
				t.Fatal("unsafe native failure", w.Code, w.Body.String())
			}
		})
	}
}

func TestProviderInventoryStalePrimaryAndSharedSafeRate(t *testing.T) {
	t.Run("stale-before-native", func(t *testing.T) {
		c, o, request := inventoryFixture(t)
		now := c.Now().Add(time.Hour)
		c.Now = func() time.Time { return now }
		h, _ := inventoryRouter(t, c, true)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request("/v1/sso/provider/get?providerID=configured-provider"))
		if w.Code != 403 || o.getCalls != 0 {
			t.Fatal("stale primary reached native provider", w.Code)
		}
	})
	t.Run("rate-unavailable", func(t *testing.T) {
		c, o, request := inventoryFixture(t)
		h, _ := inventoryRouter(t, c, true)
		c.SafeRate.Close()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request("/v1/sso/provider/get?providerID=configured-provider"))
		if w.Code != 503 || o.getCalls != 0 {
			t.Fatal("unavailable limiter admitted provider read", w.Code)
		}
	})
	t.Run("stale-after-read", func(t *testing.T) {
		c, o, request := inventoryFixture(t)
		now := c.Now()
		c.Now = func() time.Time { return now }
		o.after = func() { now = now.Add(time.Hour) }
		h, _ := inventoryRouter(t, c, true)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request("/v1/sso/provider/get?providerID=configured-provider"))
		if w.Code != 503 || strings.Contains(w.Body.String(), "provider") {
			t.Fatal("stale read disclosed provider", w.Code, w.Body.String())
		}
	})
	t.Run("shared-safe-budget", func(t *testing.T) {
		c, o, request := inventoryFixture(t)
		h, _ := inventoryRouter(t, c, true)
		limited := false
		for i := 0; i < 200; i++ {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request("/v1/sso/provider/get?providerID=configured-provider"))
			if w.Code == 429 {
				limited = true
				if w.Header().Get("Retry-After") == "" {
					t.Fatal("missing retry after")
				}
				break
			}
			if w.Code != 200 {
				t.Fatalf("unexpected status %d", w.Code)
			}
		}
		if !limited || o.getCalls == 0 {
			t.Fatal("safe limiter was not used")
		}
		before := o.listCalls
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request("/v1/sso/provider/list?organizationID=trusted-org&limit=1"))
		if w.Code != 429 || o.listCalls != before {
			t.Fatal("list obtained a separate safe-read budget", w.Code)
		}
	})
}

func TestProviderInventoryRequiresCompleteConfiguration(t *testing.T) {
	for _, sample := range []struct {
		name   string
		change func(*ProviderInventoryConfig)
	}{
		{"nil-owner", func(c *ProviderInventoryConfig) { c.Owner = nil }},
		{"typed-nil-owner", func(c *ProviderInventoryConfig) { c.Owner = (*inventoryTestOwner)(nil) }},
		{"nil-session", func(c *ProviderInventoryConfig) { c.Sessions = nil }},
		{"nil-rate", func(c *ProviderInventoryConfig) { c.SafeRate = nil }},
		{"nil-clock", func(c *ProviderInventoryConfig) { c.Now = nil }},
		{"missing-org", func(c *ProviderInventoryConfig) { c.TrustedOrganizationID = "" }},
		{"long-org", func(c *ProviderInventoryConfig) { c.TrustedOrganizationID = strings.Repeat("o", 129) }},
		{"duration", func(c *ProviderInventoryConfig) { c.MaximumDuration = 6 * time.Second }},
		{"cookie", func(c *ProviderInventoryConfig) { c.Cookie = session.CookiePolicy{} }},
	} {
		t.Run(sample.name, func(t *testing.T) {
			c, _, _ := inventoryFixture(t)
			sample.change(&c)
			if _, err := NewProviderInventoryFeature(c); err == nil {
				t.Fatal("incomplete inventory configuration accepted")
			}
		})
	}
}

func FuzzProviderInventoryDecode(f *testing.F) {
	for _, raw := range []string{"providerID=p", "organizationID=trusted-org&limit=100", "organizationID=trusted-org&limit=1&cursor=opaque", "providerID=a&ProviderID=b", "providerID=%xx", "organizationID=trusted-org&limit=1&cursor=%C3%A9"} {
		f.Add(raw)
	}
	limits := identityhttp.Limits{MaximumHeaderBytes: 8192, MaximumURLBytes: 8192, MaximumBodyBytes: 1024, MaximumDecodedBytes: 8192, MaximumFields: 4, MaximumDepth: 4}
	network, err := identityhttp.NewNetworkResolver(identityhttp.NetworkConfig{Limits: limits, MaximumForwardedHops: 4, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: testTenant}}})
	if err != nil {
		f.Fatal(err)
	}
	decoder, err := identityhttp.NewRequestDecoder(limits)
	if err != nil {
		f.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		f.Fatal(err)
	}
	cookie, err := token.Reveal()
	if err != nil {
		f.Fatal(err)
	}
	h := providerInventoryHTTP{config: ProviderInventoryConfig{TrustedOrganizationID: "trusted-org"}, network: network, decoder: decoder, cookie: "__Host-identity_session"}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 8192 {
			return
		}
		for _, op := range []string{providerInventoryGet, providerInventoryList} {
			path := "/v1/sso/provider/get"
			if op == providerInventoryList {
				path = "/v1/sso/provider/list"
			}
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.URL.RawQuery = raw
			r.RequestURI = r.URL.RequestURI()
			r.Host, r.TLS, r.RemoteAddr = "tenant.example", &tls.ConnectionState{}, "192.0.2.17:32100"
			r.AddCookie(&http.Cookie{Name: h.cookie, Value: cookie})
			s, err := h.decode(r, op)
			if err != nil {
				continue
			}
			if op == providerInventoryGet {
				if !validProviderID(string(s.provider)) {
					t.Fatal("accepted unbounded provider")
				}
			} else if s.list.OrganizationID != "trusted-org" || s.list.Limit < 1 || s.list.Limit > 100 || !providerInventoryCursor(string(s.list.Cursor)) {
				t.Fatal("accepted unbounded list selection")
			}
		}
	})
}

func TestProviderInventoryBrowserCannotSerializeOrFormatSecrets(t *testing.T) {
	b := ProviderInventoryBrowser{}
	if _, err := json.Marshal(b); err == nil {
		t.Fatal("browser marshaled")
	}
	if _, err := b.MarshalText(); err == nil {
		t.Fatal("browser marshaled text")
	}
	if got := fmt.Sprintf("%+v", b); got != "ssohttp.ProviderInventoryBrowser(redacted)" {
		t.Fatal("browser formatting not redacted")
	}
}
