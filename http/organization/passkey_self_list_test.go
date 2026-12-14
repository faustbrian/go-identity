package organizationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

var _ organizationhttp.PasskeySelfListService = (*organization.PasskeyReader)(nil)

// Real producer/current-authority witnesses remain in Reference. This seam
// observes transport custody and native output without inventing authority.
type cookieSelfListPort struct {
	tenant        identity.TenantID
	credential    session.Credential
	cursor        organization.OrganizationCursor
	limit         uint32
	correlation   string
	calls         int
	result        organization.ListOrganizationsResult
	err           error
	after         func()
	untilCanceled bool
}

func newCookieSelfListPort() *cookieSelfListPort {
	return &cookieSelfListPort{result: organization.ListOrganizationsResult{Organizations: []organization.Organization{
		{ID: "org-a", TenantID: "tenant-a", Name: "First visible", Slug: "first", Version: 1, Active: true},
		{ID: "org-b", TenantID: "tenant-a", Name: "Second visible", Slug: "second", Version: 2, Active: true},
	}, NextCursor: "bmV4dC1wYWdl"}}
}

func (p *cookieSelfListPort) list(ctx context.Context, tenant identity.TenantID, credential session.Credential, cursor organization.OrganizationCursor, limit uint32, correlation string) (organization.ListOrganizationsResult, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded native self list")
	}
	p.calls++
	p.tenant, p.credential, p.cursor, p.limit, p.correlation = tenant, credential, cursor, limit, correlation
	if p.untilCanceled {
		<-ctx.Done()
	}
	if p.after != nil {
		p.after()
	}
	return p.result, p.err
}

type passkeySelfListPort struct{ *cookieSelfListPort }

func (p *passkeySelfListPort) ListOrganizations(ctx context.Context, r organization.PasskeyListOrganizationsRequest) (organization.ListOrganizationsResult, error) {
	return p.list(ctx, r.TenantID, r.Credential, r.Cursor, r.Limit, r.CorrelationID)
}

func passkeySelfListConfig(f *cookieReadFixture, p *cookieSelfListPort, reads bool) organizationhttp.PasskeySelfListFeatureConfig {
	c := f.config
	config := organizationhttp.PasskeyReadConfig{Network: c.Network, Sessions: c.Sessions, SafeRate: c.SafeRate, Cookie: c.Cookie, Now: c.Now, MaximumDuration: c.MaximumDuration}
	if reads {
		config.Reader = passkeyReadPort{f}
	}
	return organizationhttp.PasskeySelfListFeatureConfig{Config: config, Lister: &passkeySelfListPort{p}, Get: reads, MemberList: reads}
}

func cookieSelfListFeature(t testing.TB, f *cookieReadFixture, p *cookieSelfListPort, reads bool, middleware []identityhttp.MiddlewareDescriptor) identityhttp.Feature {
	t.Helper()
	var feature identityhttp.Feature
	var err error
	if f.profile == "passkey" {
		feature, err = organizationhttp.NewPasskeySelfListFeatureWithMiddleware(passkeySelfListConfig(f, p, reads), middleware)
	} else {
		feature, err = organizationhttp.NewOAuthSelfListFeatureWithMiddleware(oauthSelfListConfig(f, p, reads), middleware)
	}
	if err != nil {
		t.Fatal(err)
	}
	return feature
}

func cookieSelfListHandler(t testing.TB, f *cookieReadFixture, p *cookieSelfListPort) http.Handler {
	t.Helper()
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{cookieSelfListFeature(t, f, p, false, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestCookieSelfListProfilesPreserveCookiePageAndProjection(t *testing.T) {
	for _, profile := range []string{"passkey", "oauth"} {
		t.Run(profile, func(t *testing.T) {
			f, p := newCookieReadFixture(t, profile), newCookieSelfListPort()
			h := cookieSelfListHandler(t, f, p)
			w := serve(t, h, f.request("/v1/organization/list?limit=2&cursor=cHJldmlvdXM"))
			var got organizationhttp.OrganizationListResponse
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Organizations) != 2 || got.Organizations[0].ID != "org-a" || got.Organizations[1].Name != "Second visible" || got.NextCursor != p.result.NextCursor {
				t.Fatal("native safe page changed", w.Code, w.Body.String())
			}
			key, _ := session.NewDigestKey(1, make([]byte, 32))
			digest, err := p.credential.Digest(key, "tenant-a")
			spec, _ := f.record.Bindings()
			if p.calls != 1 || p.tenant != "tenant-a" || p.credential.Kind() != session.CredentialCookie || p.cursor != "cHJldmlvdXM" || p.limit != 2 || p.correlation != string(organization.ListOrganizations) || err != nil || digest != spec.Lookup || f.calls != 0 {
				t.Fatal("native cookie or page custody changed")
			}
			for _, secret := range []string{f.base.wire, "tenantID", "userID", "membership", "authority", "factor-a", "credential"} {
				if strings.Contains(w.Body.String(), secret) {
					t.Fatal("private metadata disclosed")
				}
			}
			if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("read issued a credential or lost safe headers")
			}
			p.result = organization.ListOrganizationsResult{}
			w = serve(t, h, f.request("/v1/organization/list?limit=200"))
			if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"organizations":[]}` || p.limit != 200 {
				t.Fatal("empty final page or maximum limit changed", w.Code)
			}
		})
	}
}

func TestCookieSelfListProfilesRejectClosedEnvelopeBeforeOwners(t *testing.T) {
	for _, profile := range []string{"passkey", "oauth"} {
		for _, query := range []string{"", "limit=0", "limit=201", "limit=01", "limit=1e2", "limit=%2B1", "limit=2&limit=1", "limit=2&cursor=", "limit=2&cursor=a&cursor=b", "limit=2&cursor=bad%2Fcursor", "limit=2&cursor=" + strings.Repeat("a", 513), "limit=2&userID=other", "limit=2&tenantID=other", "limit=2&organizationID=other"} {
			t.Run(profile+"/"+query, func(t *testing.T) {
				f, p := newCookieReadFixture(t, profile), newCookieSelfListPort()
				before := f.base.reads.Load()
				w := serve(t, cookieSelfListHandler(t, f, p), f.request("/v1/organization/list?"+query))
				if w.Code != 400 || p.calls != 0 || f.base.reads.Load() != before {
					t.Fatal("noncanonical query reached authority", w.Code)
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
			"key":       func(r *http.Request) { r.Header.Set("Idempotency-Key", "synthetic") },
			"body":      func(r *http.Request) { r.ContentLength = 1 },
			"trailer":   func(r *http.Request) { r.Trailer = http.Header{"Cookie": []string{"synthetic"}} },
			"method":    func(r *http.Request) { r.Method = http.MethodPost },
			"host":      func(r *http.Request) { r.Host = "other.example" },
			"plaintext": func(r *http.Request) { r.TLS = nil },
		} {
			t.Run(profile+"/"+name, func(t *testing.T) {
				f, p := newCookieReadFixture(t, profile), newCookieSelfListPort()
				r := f.request("/v1/organization/list?limit=2")
				change(r)
				before := f.base.reads.Load()
				w := serve(t, cookieSelfListHandler(t, f, p), r)
				if w.Code < 400 || p.calls != 0 || f.base.reads.Load() != before {
					t.Fatal("alternate credential channel reached authority", w.Code)
				}
			})
		}
	}
}

func TestCookieSelfListProfilesWithholdUnsafeAndLatePages(t *testing.T) {
	for _, profile := range []string{"passkey", "oauth"} {
		for _, mode := range []string{"inactive", "wrong profile", "factor epoch", "native forbidden", "native unavailable", "expired", "cancelled", "safe unavailable", "panic", "deadline", "tenant", "unordered", "over-limit"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				f, p := newCookieReadFixture(t, profile), newCookieSelfListPort()
				h := cookieSelfListHandler(t, f, p)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				want, beforeNative := 503, false
				switch mode {
				case "inactive":
					f.base.inactive, beforeNative, want = true, true, 403
				case "wrong profile":
					f.record = newMFAReadFixture(t).record
					beforeNative, want = true, 403
				case "factor epoch":
					v, _ := f.current.Bindings()
					v.Factor.Binding.Version++
					f.current, _ = session.NewAuthoritySnapshot(v)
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
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, 30*time.Millisecond)
					defer stop()
				case "tenant":
					p.result.Organizations[0].TenantID = "other"
				case "unordered":
					p.result.Organizations[1].ID = "org-0"
				case "over-limit":
					p.result.Organizations = append(p.result.Organizations, p.result.Organizations[1])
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
}

func TestCookieSelfListProfilesSelectionAndWire(t *testing.T) {
	for _, profile := range []string{"passkey", "oauth"} {
		for _, reads := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reads=%t", profile, reads), func(t *testing.T) {
				f, p := newCookieReadFixture(t, profile), newCookieSelfListPort()
				feature := cookieSelfListFeature(t, f, p, reads, nil)
				h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Current self organizations", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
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
				scheme := map[string]string{"passkey": "OrganizationPasskeyCookie", "oauth": "OrganizationOAuthCookie"}[profile]
				if json.Unmarshal(doc.JSON(), &shape) != nil || len(shape.Components.SecuritySchemes) != 1 || shape.Components.SecuritySchemes[scheme] == nil || strings.Contains(string(doc.JSON()), "OrganizationBearer") || strings.Contains(string(doc.JSON()), "OrganizationMFAPasswordCookie") {
					t.Fatal("self list advertised the wrong profile")
				}
				params := shape.Paths["/v1/organization/list"].Get.Parameters
				if len(params) != 2 || params[0].Name != "limit" || !params[0].Required || string(params[0].Schema["maximum"]) != "200" || params[0].Schema["default"] != nil || params[1].Name != "cursor" {
					t.Fatal("canonical page query changed")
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
				old, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{cookieFeature(t, f, true, true, nil)}})
				if err != nil || serve(t, old, f.request("/v1/organization/list?limit=2")).Code != 404 {
					t.Fatal("existing read selection enabled self list", err)
				}
				if _, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature, cookieFeature(t, f, true, true, nil)}}); reads && err == nil {
					t.Fatal("duplicate credential operation accepted")
				}
			})
		}
	}
}

func TestPasskeySelfListSelectedDependenciesAndRedaction(t *testing.T) {
	f := newCookieReadFixture(t, "passkey")
	for _, mode := range []string{"lister", "typed lister", "reader", "typed reader", "sessions", "rate", "cookie", "clock", "duration"} {
		t.Run(mode, func(t *testing.T) {
			c := passkeySelfListConfig(f, newCookieSelfListPort(), false)
			switch mode {
			case "lister":
				c.Lister = nil
			case "typed lister":
				c.Lister = (*organization.PasskeyReader)(nil)
			case "reader":
				c.Get = true
			case "typed reader":
				c.MemberList = true
				c.Config.Reader = (*organization.PasskeyReader)(nil)
			case "sessions":
				c.Config.Sessions = nil
			case "rate":
				c.Config.SafeRate = nil
			case "cookie":
				c.Config.Cookie = session.CookiePolicy{}
			case "clock":
				c.Config.Now = nil
			case "duration":
				c.Config.MaximumDuration = 31 * time.Second
			}
			if _, err := organizationhttp.NewPasskeySelfListFeature(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid selected dependency accepted", err)
			}
		})
	}
	c := passkeySelfListConfig(f, newCookieSelfListPort(), false)
	if _, err := json.Marshal(c); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("config serialized borrowed owners", err)
	}
	if _, err := c.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("config text serialized borrowed owners", err)
	}
	if !strings.Contains(fmt.Sprintf("%#v", c), "redacted") || !strings.Contains(c.LogValue().String(), "redacted") {
		t.Fatal("config formatting exposed owners")
	}
}

func TestCookieSelfListProfilesShareRateAndFrozenCustody(t *testing.T) {
	for _, profile := range []string{"passkey", "oauth"} {
		t.Run(profile+"/shared rate", func(t *testing.T) {
			f, p := newCookieReadFixture(t, profile), newCookieSelfListPort()
			h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{cookieSelfListFeature(t, f, p, true, nil)}})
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
				t.Fatal("self list escaped shared budget", w.Code)
			}
		})
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/late=%t", profile, late), func(t *testing.T) {
				f, p := newCookieReadFixture(t, profile), newCookieSelfListPort()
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
				h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{cookieSelfListFeature(t, f, p, false, middleware)}})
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
				digest, err := p.credential.Digest(key, "tenant-a")
				spec, _ := f.record.Bindings()
				if w.Code != 200 || p.tenant != "tenant-a" || p.limit != 2 || p.cursor != "cHJldmlvdXM" || err != nil || digest != spec.Lookup {
					t.Fatal("middleware replaced frozen custody", w.Code)
				}
			})
		}
	}
}
