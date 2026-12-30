package organizationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// The primary-owned Reference witness uses genuine OTP/PostgreSQL authority.
// This narrow native seam observes HTTP credential and page custody only.
type mfaSelfListPort struct {
	last          organization.MFAPasswordListOrganizationsRequest
	calls         int
	result        organization.ListOrganizationsResult
	err           error
	after         func()
	untilCanceled bool
}

func (p *mfaSelfListPort) ListOrganizations(ctx context.Context, r organization.MFAPasswordListOrganizationsRequest) (organization.ListOrganizationsResult, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded native self list")
	}
	p.calls++
	p.last = r
	if p.untilCanceled {
		<-ctx.Done()
	}
	if p.after != nil {
		p.after()
	}
	return p.result, p.err
}

func newMFASelfListPort() *mfaSelfListPort {
	return &mfaSelfListPort{result: organization.ListOrganizationsResult{Organizations: []organization.Organization{
		{ID: "org-a", TenantID: "tenant-a", Name: "First visible", Slug: "first", Version: 1, Active: true},
		{ID: "org-b", TenantID: "tenant-a", Name: "Second visible", Slug: "second", Version: 2, Active: true},
	}, NextCursor: "bmV4dC1wYWdl"}}
}

func mfaSelfListFeature(t testing.TB, f *mfaReadFixture, p *mfaSelfListPort, reads bool, middleware []identityhttp.MiddlewareDescriptor) identityhttp.Feature {
	t.Helper()
	c := f.config
	if !reads {
		c.Reader = nil
	}
	feature, err := organizationhttp.NewMFAPasswordSelfListFeatureWithMiddleware(organizationhttp.MFAPasswordSelfListFeatureConfig{Config: c, Lister: p, Get: reads, MemberList: reads}, middleware)
	if err != nil {
		t.Fatal(err)
	}
	return feature
}

func mfaSelfListHandler(t testing.TB, f *mfaReadFixture, p *mfaSelfListPort) http.Handler {
	t.Helper()
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{mfaSelfListFeature(t, f, p, false, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestMFAPasswordSelfListPreservesCookiePageAndSafeProjection(t *testing.T) {
	f := newMFAReadFixture(t)
	p := newMFASelfListPort()
	h := mfaSelfListHandler(t, f, p)
	w := serve(t, h, f.request("/v1/organization/list?limit=2&cursor=cHJldmlvdXM"))
	var got organizationhttp.OrganizationListResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Organizations) != 2 || got.Organizations[0].ID != "org-a" || got.Organizations[1].Name != "Second visible" || got.NextCursor != p.result.NextCursor {
		t.Fatal("self page lost native ordering or continuation", w.Code, w.Body.String())
	}
	if p.calls != 1 || p.last.TenantID != "tenant-a" || p.last.Credential.Kind() != session.CredentialCookie || p.last.Cursor != "cHJldmlvdXM" || p.last.Limit != 2 || p.last.CorrelationID == "" || f.port.calls != 0 {
		t.Fatal("self page changed native credential, scope or selectors")
	}
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	digest, err := p.last.Credential.Digest(key, "tenant-a")
	spec, _ := f.record.Bindings()
	if err != nil || digest != spec.Lookup {
		t.Fatal("self page replaced the original cookie credential")
	}
	for _, private := range []string{f.base.wire, "tenantID", "userID", "membership", "authority", "factor-a", "credential"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("self page exposed private metadata")
		}
	}
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("read issued a credential or lost safe response headers")
	}
	p.result = organization.ListOrganizationsResult{}
	w = serve(t, h, f.request("/v1/organization/list?limit=200"))
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"organizations":[]}` || p.last.Limit != 200 {
		t.Fatal("empty final page or maximum limit changed", w.Code)
	}
}

func TestMFAPasswordSelfListRejectsClosedEnvelopeBeforeOwners(t *testing.T) {
	for _, query := range []string{"", "limit=0", "limit=201", "limit=01", "limit=1e2", "limit=%2B1", "limit=2&limit=1", "limit=2&cursor=", "limit=2&cursor=a&cursor=b", "limit=2&cursor=bad%2Fcursor", "limit=2&cursor=" + strings.Repeat("a", 513), "limit=2&userID=other", "limit=2&tenantID=other", "limit=2&organizationID=other", "limit=2&idempotencyKey=other"} {
		t.Run(query, func(t *testing.T) {
			f := newMFAReadFixture(t)
			p := newMFASelfListPort()
			h := mfaSelfListHandler(t, f, p)
			before := f.base.reads.Load()
			w := serve(t, h, f.request("/v1/organization/list?"+query))
			if w.Code != 400 || p.calls != 0 || f.base.reads.Load() != before {
				t.Fatal("noncanonical self page reached authority", w.Code)
			}
		})
	}
	for name, change := range map[string]func(*http.Request){
		"bearer":         func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") },
		"empty bearer":   func(r *http.Request) { r.Header["Authorization"] = []string{""} },
		"missing cookie": func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate cookie": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-organization_session", Value: "synthetic"})
		},
		"wrong cookie":      func(r *http.Request) { r.Header.Set("Cookie", "other=synthetic") },
		"key":               func(r *http.Request) { r.Header.Set("Idempotency-Key", "synthetic") },
		"body":              func(r *http.Request) { r.ContentLength = 1 },
		"trailer":           func(r *http.Request) { r.Trailer = http.Header{"Cookie": []string{"synthetic"}} },
		"transfer encoding": func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		"method":            func(r *http.Request) { r.Method = http.MethodPost },
		"host":              func(r *http.Request) { r.Host = "other.example" },
		"plaintext":         func(r *http.Request) { r.TLS = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newMFAReadFixture(t)
			p := newMFASelfListPort()
			h := mfaSelfListHandler(t, f, p)
			r := f.request("/v1/organization/list?limit=2")
			change(r)
			before := f.base.reads.Load()
			w := serve(t, h, r)
			if w.Code < 400 || p.calls != 0 || f.base.reads.Load() != before {
				t.Fatal("alternate credential channel reached authority", w.Code)
			}
		})
	}
}

func TestMFAPasswordSelfListWithholdsUnsafeNativePages(t *testing.T) {
	for _, mode := range []string{"tenant", "inactive", "version", "duplicate", "unordered", "over-limit", "name", "slug", "id", "cursor", "empty-cursor"} {
		t.Run(mode, func(t *testing.T) {
			f := newMFAReadFixture(t)
			p := newMFASelfListPort()
			switch mode {
			case "tenant":
				p.result.Organizations[0].TenantID = "other"
			case "inactive":
				p.result.Organizations[0].Active = false
			case "version":
				p.result.Organizations[0].Version = 0
			case "duplicate":
				p.result.Organizations[1].ID = "org-a"
			case "unordered":
				p.result.Organizations[1].ID = "org-0"
			case "over-limit":
				p.result.Organizations = append(p.result.Organizations, p.result.Organizations[1])
			case "name":
				p.result.Organizations[0].Name = string([]byte{255})
			case "slug":
				p.result.Organizations[0].Slug = "invalid/slug"
			case "id":
				p.result.Organizations[0].ID = "bad id"
			case "cursor":
				p.result.NextCursor = organization.OrganizationCursor(strings.Repeat("a", 513))
			case "empty-cursor":
				p.result.Organizations = nil
			}
			w := serve(t, mfaSelfListHandler(t, f, p), f.request("/v1/organization/list?limit=2"))
			if w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"error":"unavailable"}` {
				t.Fatal("unsafe native page disclosed partial output", w.Code)
			}
		})
	}
}

func TestMFAPasswordSelfListCurrentAdmissionAndLateOutput(t *testing.T) {
	for _, mode := range []string{"inactive", "factor epoch", "password only", "native forbidden", "native unavailable", "expired", "cancelled", "safe unavailable", "panic", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := newMFAReadFixture(t)
			p := newMFASelfListPort()
			h := mfaSelfListHandler(t, f, p)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := 503
			beforeNative := false
			switch mode {
			case "inactive":
				f.base.inactive, beforeNative, want = true, true, 403
			case "factor epoch":
				vector, _ := f.current.Bindings()
				vector.Factor.Binding.Version++
				f.current, _ = session.NewAuthoritySnapshot(vector)
				beforeNative, want = true, 403
			case "password only":
				token, err := session.ParseToken(f.base.wire)
				if err != nil {
					t.Fatal(err)
				}
				credential, _ := session.NewCredential(session.CredentialCookie, token)
				got, err := f.base.c.Sessions.Get(t.Context(), session.GetRequest{TenantID: "tenant-a", Credential: credential})
				if err != nil || !got.Authenticated {
					t.Fatal("ordinary password fixture unavailable", err)
				}
				f.record = got.Session
				spec, _ := got.Session.Bindings()
				f.current = spec.Authority
				beforeNative, want = true, 403
			case "native forbidden":
				p.err, want = organization.ErrForbidden, 403
			case "native unavailable":
				p.err = organization.ErrUnavailable
			case "expired":
				p.after = func() { f.base.now = f.base.now.Add(20 * time.Second) }
			case "cancelled":
				p.after = cancel
			case "safe unavailable":
				if err := f.config.SafeRate.Close(); err != nil {
					t.Fatal(err)
				}
				beforeNative = true
			case "panic":
				p.after = func() { panic("synthetic private page failure") }
			case "deadline":
				p.untilCanceled = true
				var deadlineCancel context.CancelFunc
				ctx, deadlineCancel = context.WithTimeout(ctx, 30*time.Millisecond)
				defer deadlineCancel()
			}
			w := serve(t, h, f.request("/v1/organization/list?limit=2").WithContext(ctx))
			var failure map[string]string
			if w.Code != want || json.Unmarshal(w.Body.Bytes(), &failure) != nil || len(failure) != 1 || failure["error"] == "" || strings.Contains(w.Body.String(), "visible") {
				t.Fatal("withdrawn or failed authority disclosed page", w.Code)
			}
			if beforeNative && p.calls != 0 {
				t.Fatal("withdrawn admission reached native list")
			}
		})
	}
}

func TestMFAPasswordSelfListSelectionAndWire(t *testing.T) {
	f := newMFAReadFixture(t)
	p := newMFASelfListPort()
	for _, reads := range []bool{false, true} {
		feature := mfaSelfListFeature(t, f, p, reads, nil)
		h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "MFA self organization list", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		r := f.request("/v1/organization/list?limit=2")
		w := serve(t, h, r)
		if w.Code != 200 {
			t.Fatal("documented native self list failed", w.Code)
		}
		assertWireResponse(t, doc.JSON(), r, w)
		var shape struct {
			Paths map[string]struct {
				Get struct {
					Parameters []struct {
						Name     string
						Required bool
						Schema   map[string]json.RawMessage
					}
				}
			}
			Components struct{ SecuritySchemes map[string]json.RawMessage }
		}
		if json.Unmarshal(doc.JSON(), &shape) != nil || len(shape.Components.SecuritySchemes) != 1 || shape.Components.SecuritySchemes["OrganizationMFAPasswordCookie"] == nil || strings.Contains(string(doc.JSON()), "OrganizationBearer") {
			t.Fatal("self list advertised the wrong credential scheme")
		}
		params := shape.Paths["/v1/organization/list"].Get.Parameters
		if len(params) != 2 || params[0].Name != "limit" || !params[0].Required || string(params[0].Schema["maximum"]) != "200" || params[0].Schema["default"] != nil || params[1].Name != "cursor" {
			t.Fatal("self list changed the canonical closed page query")
		}
		for _, path := range []string{"get?organizationID=organization-a", "member/list?organizationID=organization-a"} {
			r := f.request("/v1/organization/" + path)
			w := serve(t, h, r)
			want := 404
			if reads {
				want = 200
				assertWireResponse(t, doc.JSON(), r, w)
			}
			if w.Code != want {
				t.Fatal("optional sibling selection changed", path, w.Code)
			}
		}
		if len(shape.Paths) != map[bool]int{false: 1, true: 3}[reads] {
			t.Fatal("self list advertised unselected operations")
		}
	}
	old, err := organizationhttp.NewMFAPasswordReadFeature(organizationhttp.MFAPasswordReadFeatureConfig{Config: f.config, Get: true})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Legacy MFA reads", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{old}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(doc.JSON()), `"/v1/organization/list"`) || serve(t, h, f.request("/v1/organization/list?limit=2")).Code != 404 {
		t.Fatal("legacy profile silently enabled self list")
	}
	legacy, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.base.c, Get: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{mfaSelfListFeature(t, f, p, true, nil), legacy}}); err == nil {
		t.Fatal("mixed credential profiles accepted")
	}
}

func TestMFAPasswordSelfListSelectedDependencies(t *testing.T) {
	f := newMFAReadFixture(t)
	for _, mode := range []string{"lister", "typed lister", "selected reader", "typed reader", "sessions", "safe", "cookie", "clock", "duration"} {
		t.Run(mode, func(t *testing.T) {
			c := organizationhttp.MFAPasswordSelfListFeatureConfig{Config: f.config, Lister: newMFASelfListPort()}
			switch mode {
			case "lister":
				c.Lister = nil
			case "typed lister":
				c.Lister = (*mfaSelfListPort)(nil)
			case "selected reader":
				c.Get, c.Config.Reader = true, nil
			case "typed reader":
				c.MemberList, c.Config.Reader = true, (*mfaReadPort)(nil)
			case "sessions":
				c.Config.Sessions = nil
			case "safe":
				c.Config.SafeRate = nil
			case "cookie":
				c.Config.Cookie = session.CookiePolicy{}
			case "clock":
				c.Config.Now = nil
			case "duration":
				c.Config.MaximumDuration = 31 * time.Second
			}
			if _, err := organizationhttp.NewMFAPasswordSelfListFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid selected owner accepted", err)
			}
		})
	}
}

func TestMFAPasswordSelfListSharesSafeRateAndFrozenCustody(t *testing.T) {
	t.Run("shared safe", func(t *testing.T) {
		f := newMFAReadFixture(t)
		p := newMFASelfListPort()
		h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{mfaSelfListFeature(t, f, p, true, nil)}})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 100; i++ {
			if w := serve(t, h, f.request("/v1/organization/get?organizationID=organization-a")); w.Code != 200 {
				t.Fatal("early safe denial", i, w.Code)
			}
		}
		w := serve(t, h, f.request("/v1/organization/list?limit=2"))
		if w.Code != 429 || p.calls != 0 || w.Header().Get("Retry-After") == "" {
			t.Fatal("self list escaped shared safe budget", w.Code)
		}
	})
	for _, late := range []bool{false, true} {
		t.Run(map[bool]string{false: "frozen custody", true: "original expiry"}[late], func(t *testing.T) {
			f := newMFAReadFixture(t)
			p := newMFASelfListPort()
			middleware := []identityhttp.MiddlewareDescriptor{{Owner: "organization", Middleware: identityhttp.Middleware{Name: "self-list-custody", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if late {
						f.base.now = f.base.now.Add(20 * time.Second)
					}
					r.Header.Set("Cookie", "__Host-organization_session=synthetic")
					r.Host = "other.example"
					r.URL.RawQuery = "limit=200&cursor=other"
					next.ServeHTTP(w, r)
				})
			}}}}
			h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{mfaSelfListFeature(t, f, p, false, middleware)}})
			if err != nil {
				t.Fatal(err)
			}
			w := serve(t, h, f.request("/v1/organization/list?limit=2&cursor=cHJldmlvdXM"))
			if late {
				if w.Code != 503 || p.calls != 0 {
					t.Fatal("middleware renewed original validity", w.Code)
				}
				return
			}
			key, _ := session.NewDigestKey(1, make([]byte, 32))
			digest, err := p.last.Credential.Digest(key, "tenant-a")
			spec, _ := f.record.Bindings()
			if w.Code != 200 || p.last.TenantID != "tenant-a" || p.last.Limit != 2 || p.last.Cursor != "cHJldmlvdXM" || err != nil || digest != spec.Lookup {
				t.Fatal("middleware replaced frozen page custody", w.Code)
			}
		})
	}
}

func FuzzMFAPasswordSelfListQuery(f *testing.F) {
	for _, seed := range []string{"limit=1", "limit=200&cursor=cHJldmlvdXM", "", "limit=01", "limit=2&limit=1", "limit=2&cursor=", "limit=2&cursor=%FF", "limit=1&userID=other", "limit=201", "limit=2&cursor=" + strings.Repeat("a", 513)} {
		f.Add(seed)
	}
	decimal := regexp.MustCompile(`^[1-9][0-9]{0,2}$`)
	cursor := regexp.MustCompile(`^[A-Za-z0-9_-]{1,512}$`)
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			return
		}
		x := newMFAReadFixture(t)
		p := newMFASelfListPort()
		p.result = organization.ListOrganizationsResult{}
		h := mfaSelfListHandler(t, x, p)
		r := x.request("/v1/organization/list?limit=1")
		r.URL.RawQuery = raw
		w := serve(t, h, r)
		if p.calls != 0 {
			q, err := url.ParseQuery(raw)
			if err != nil || len(q["limit"]) != 1 || !decimal.MatchString(q.Get("limit")) {
				t.Fatal("noncanonical limit reached native self list")
			}
			n, err := strconv.Atoi(q.Get("limit"))
			if err != nil || n > 200 || p.last.Limit != uint32(n) || p.last.TenantID != "tenant-a" || p.last.Credential.Kind() != session.CredentialCookie || p.calls != 1 {
				t.Fatal("query changed native bound or credential custody")
			}
			for key, values := range q {
				if key != "limit" && key != "cursor" || len(values) != 1 || key == "cursor" && !cursor.MatchString(values[0]) {
					t.Fatal("alternate selector reached native self list")
				}
			}
			if string(p.last.Cursor) != q.Get("cursor") {
				t.Fatal("transport rewrote native continuation")
			}
		}
		if w.Code == 200 && p.calls != 1 || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), x.base.wire) {
			t.Fatal("self list bypassed owner or exported credential material")
		}
	})
}

// organizationCursorShape is the documented opaque cursor: 1..512 bytes of
// base64url letters, digits, '-' and '_'.
var organizationCursorShape = regexp.MustCompile(`^[A-Za-z0-9_-]{1,512}$`)

// FuzzMFAPasswordSelfListCursor passes exactly the cursors of the documented
// shape to the owner, byte-exact, and refuses every other one before it.
func FuzzMFAPasswordSelfListCursor(f *testing.F) {
	for _, seed := range []string{"cHJldmlvdXM", "a", strings.Repeat("a", 512), strings.Repeat("a", 513), "bad/cursor", "bad+cursor", "bad=", "é", " a", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 2048 {
			return
		}
		// A fresh fixture per input: the shared one's rate limiter would
		// refuse later inputs with 429.
		fx := newMFAReadFixture(t)
		p := newMFASelfListPort()
		w := serve(t, mfaSelfListHandler(t, fx, p), fx.request("/v1/organization/list?limit=2&cursor="+url.QueryEscape(raw)))
		if organizationCursorShape.MatchString(raw) {
			if w.Code != 200 || p.calls != 1 || string(p.last.Cursor) != raw {
				t.Fatal("a cursor of the documented shape did not reach the owner byte-exact", w.Code, raw)
			}
			return
		}
		if w.Code != 400 || p.calls != 0 {
			t.Fatal("a cursor outside the documented shape reached the owner", w.Code, raw)
		}
	})
}
