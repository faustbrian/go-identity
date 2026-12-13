package organizationhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// Native producer/current-authority contracts have separate real PostgreSQL
// witnesses in Reference. This seam checks transport custody and projection.
type cookieReadFixture struct {
	*mfaReadFixture
	profile        string
	lastCredential session.Credential
	lastTenant     string
	lastOrg        organization.ID
	lastCursor     string
	lastLimit      uint32
	calls          int
}

func newCookieReadFixture(t testing.TB, profile string) *cookieReadFixture {
	t.Helper()
	f := &cookieReadFixture{mfaReadFixture: newMFAReadFixture(t), profile: profile}
	spec, _ := f.record.Bindings()
	spec.Authentication.Proof.Method = profile
	spec.Authentication.Proof.Purpose = "session-issue"
	spec.Authentication.Proof.Assurance = auth.AssuranceSingleFactor
	v, _ := spec.Authority.Bindings()
	if profile == "passkey" {
		spec.Authentication.Proof.Assurance = auth.AssurancePhishingResistant
		v.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "rp-a", Version: 3}}
	}
	spec.Authority, _ = session.NewAuthoritySnapshot(v)
	var err error
	f.record, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	f.current = spec.Authority
	return f
}

func (f *cookieReadFixture) read(ctx context.Context, tenant string, credential session.Credential, org organization.ID, cursor string, limit uint32) (organization.View, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded organization read")
	}
	f.calls++
	f.lastCredential, f.lastTenant, f.lastOrg, f.lastCursor, f.lastLimit = credential, tenant, org, cursor, limit
	if f.port.untilCanceled {
		<-ctx.Done()
	}
	if f.port.after != nil {
		f.port.after()
	}
	return f.port.view, f.port.err
}

func cookieFeature(t testing.TB, f *cookieReadFixture, get, members bool, m []identityhttp.MiddlewareDescriptor) identityhttp.Feature {
	t.Helper()
	c := f.config
	var feature identityhttp.Feature
	var err error
	if f.profile == "passkey" {
		feature, err = organizationhttp.NewPasskeyReadFeatureWithMiddleware(organizationhttp.PasskeyReadFeatureConfig{Config: organizationhttp.PasskeyReadConfig{Network: c.Network, Sessions: c.Sessions, Reader: passkeyReadPort{f}, SafeRate: c.SafeRate, Cookie: c.Cookie, Now: c.Now, MaximumDuration: c.MaximumDuration}, Get: get, MemberList: members}, m)
	} else {
		feature, err = organizationhttp.NewOAuthReadFeatureWithMiddleware(organizationhttp.OAuthReadFeatureConfig{Config: organizationhttp.OAuthReadConfig{Network: c.Network, Sessions: c.Sessions, Reader: oauthReadPort{f}, SafeRate: c.SafeRate, Cookie: c.Cookie, Now: c.Now, MaximumDuration: c.MaximumDuration}, Get: get, MemberList: members}, m)
	}
	if err != nil {
		t.Fatal(err)
	}
	return feature
}

func cookieHandler(t testing.TB, f *cookieReadFixture) http.Handler {
	t.Helper()
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{cookieFeature(t, f, true, true, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestCookieReadProfilesExactCustodyAndSafeWire(t *testing.T) {
	for _, profile := range []string{"passkey", "oauth"} {
		t.Run(profile, func(t *testing.T) {
			f := newCookieReadFixture(t, profile)
			h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Organization cookie reads", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{cookieFeature(t, f, true, true, nil)}})
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{"get?organizationID=organization-a", "member/list?organizationID=organization-a&limit=1&cursor=user-a"} {
				r := f.request("/v1/organization/" + path)
				w := serve(t, h, r)
				var got organizationhttp.ReadResponse
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Organization.Name != "Current organization" || got.Membership.UserID != "user-a" {
					t.Fatal("safe current projection failed", w.Code, w.Body.String())
				}
				assertWireResponse(t, doc.JSON(), r, w)
				if f.lastCredential.Kind() != session.CredentialCookie || f.lastTenant != "tenant-a" || f.lastOrg != "organization-a" {
					t.Fatal("typed native request lost custody")
				}
				key, _ := session.NewDigestKey(1, make([]byte, 32))
				digest, _ := f.lastCredential.Digest(key, "tenant-a")
				spec, _ := f.record.Bindings()
				if digest != spec.Lookup {
					t.Fatal("native request replaced original credential")
				}
				for _, private := range []string{f.base.wire, "rp-a", "factor-a", "authority", "credential", "tenantID"} {
					if strings.Contains(w.Body.String(), private) {
						t.Fatal("private read data escaped")
					}
				}
			}
			if f.lastCursor != "user-a" || f.lastLimit != 1 {
				t.Fatal("exclusive member page selectors changed")
			}
		})
	}
}

func TestCookieReadProfilesRejectEnvelopeBeforeOwners(t *testing.T) {
	for _, profile := range []string{"passkey", "oauth"} {
		for name, change := range map[string]func(*http.Request){
			"bearer":             func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") },
			"empty bearer":       func(r *http.Request) { r.Header["Authorization"] = []string{""} },
			"missing cookie":     func(r *http.Request) { r.Header.Del("Cookie") },
			"duplicate cookie":   func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__Host-organization_session", Value: "other"}) },
			"tenant override":    func(r *http.Request) { r.URL.RawQuery += "&tenantID=other" },
			"actor override":     func(r *http.Request) { r.URL.RawQuery += "&userID=other" },
			"duplicate selector": func(r *http.Request) { r.URL.RawQuery += "&organizationID=other" },
			"page on get":        func(r *http.Request) { r.URL.RawQuery += "&limit=1" },
			"body":               func(r *http.Request) { r.ContentLength = 1 },
			"key":                func(r *http.Request) { r.Header.Set("Idempotency-Key", "other") },
			"trailer":            func(r *http.Request) { r.Trailer = http.Header{"Cookie": []string{"other"}} },
			"http":               func(r *http.Request) { r.TLS = nil },
			"unknown host":       func(r *http.Request) { r.Host = "other.example" },
		} {
			t.Run(profile+"/"+name, func(t *testing.T) {
				f := newCookieReadFixture(t, profile)
				r := f.request("/v1/organization/get?organizationID=organization-a")
				change(r)
				before := f.base.reads.Load()
				w := serve(t, cookieHandler(t, f), r)
				if w.Code == 200 || f.calls != 0 || f.base.reads.Load() != before {
					t.Fatal("invalid envelope reached native owners", w.Code)
				}
			})
		}
		for _, query := range []string{"limit=0", "limit=101", "limit=01", "limit=1&limit=2", "cursor=", "cursor=a&cursor=b", "unexpected=x"} {
			t.Run(profile+"/"+query, func(t *testing.T) {
				f := newCookieReadFixture(t, profile)
				w := serve(t, cookieHandler(t, f), f.request("/v1/organization/member/list?organizationID=organization-a&"+query))
				if w.Code != 400 || f.calls != 0 {
					t.Fatal("invalid page admitted", w.Code)
				}
			})
		}
	}
}

func TestCookieReadProfilesDenyCurrentAuthorityAndLateViews(t *testing.T) {
	for _, profile := range []string{"passkey", "oauth"} {
		for _, boundary := range []string{"inactive", "wrong profile", "other cookie profile", "wrong assurance", "wrong purpose", "organization-bound", "missing factor fence", "stale factor", "stale credential", "stale RP", "missing RP", "unexpected RP", "MFA", "foreign tenant", "wrong credential", "native denied", "late", "foreign view", "bad page", "deadline"} {
			if profile == "oauth" && (boundary == "stale RP" || boundary == "missing RP") || profile == "passkey" && boundary == "unexpected RP" {
				continue
			}
			t.Run(profile+"/"+boundary, func(t *testing.T) {
				f := newCookieReadFixture(t, profile)
				spec, _ := f.record.Bindings()
				v, _ := spec.Authority.Bindings()
				rebuild := false
				switch boundary {
				case "inactive":
					f.base.inactive = true
				case "wrong profile":
					spec.Authentication.Proof.Method = "password"
					spec.Authentication.Proof.Assurance = auth.AssuranceSingleFactor
					rebuild = true
				case "other cookie profile":
					if profile == "passkey" {
						spec.Authentication.Proof.Method = "oauth"
						spec.Authentication.Proof.Assurance = auth.AssuranceSingleFactor
						v.Passkey = session.OptionalAuthorityBinding{}
					} else {
						spec.Authentication.Proof.Method = "passkey"
						spec.Authentication.Proof.Assurance = auth.AssurancePhishingResistant
						v.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "rp-a", Version: 3}}
					}
					rebuild = true
				case "wrong assurance":
					if profile == "passkey" {
						spec.Authentication.Proof.Assurance = auth.AssuranceSingleFactor
					} else {
						spec.Authentication.Proof.Assurance = auth.AssurancePhishingResistant
					}
					rebuild = true
				case "wrong purpose":
					spec.Authentication.Proof.Purpose = "different-purpose"
					rebuild = true
				case "organization-bound":
					v.ActiveOrganizationID = "other-organization"
					v.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization-scope", Version: 3}}
					rebuild = true
				case "missing factor fence":
					v.Factor = session.OptionalAuthorityBinding{}
					rebuild = true
				case "missing RP":
					v.Passkey = session.OptionalAuthorityBinding{}
					rebuild = true
				case "unexpected RP":
					v.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "other-rp", Version: 1}}
					rebuild = true
				case "stale factor":
					v.Factor.Binding.Version++
					f.current, _ = session.NewAuthoritySnapshot(v)
				case "stale RP":
					v.Passkey.Binding.Version++
					f.current, _ = session.NewAuthoritySnapshot(v)
				case "stale credential":
					v.Credential.Version++
					f.current, _ = session.NewAuthoritySnapshot(v)
				case "MFA":
					f.record = newMFAReadFixture(t).record
				case "foreign tenant":
					spec.TenantID = "other"
					spec.Authentication.Proof.Tenant = "other"
					rebuild = true
				case "wrong credential":
					token, err := session.NewToken(32)
					if err != nil {
						t.Fatal(err)
					}
					f.base.wire, _ = token.Reveal()
				case "native denied":
					f.port.err = organization.ErrForbidden
				case "late":
					f.port.after = func() { f.base.now = f.base.now.Add(20 * time.Second) }
				case "foreign view":
					f.port.view.Organization.TenantID = "other"
				case "bad page":
					f.port.view.NextCursor = "other"
				case "deadline":
					f.port.untilCanceled = true
				}
				if rebuild {
					var err error
					spec.Authority, err = session.NewAuthoritySnapshot(v)
					if err != nil {
						t.Fatal(err)
					}
					f.record, err = session.NewSession(spec)
					if err != nil {
						t.Fatal(err)
					}
					f.current = spec.Authority
				}
				r := f.request("/v1/organization/member/list?organizationID=organization-a&limit=1")
				if boundary == "deadline" {
					ctx, cancel := context.WithTimeout(r.Context(), 20*time.Millisecond)
					defer cancel()
					r = r.WithContext(ctx)
				}
				w := serve(t, cookieHandler(t, f), r)
				want := 403
				if boundary == "late" || boundary == "foreign view" || boundary == "bad page" || boundary == "deadline" {
					want = 503
				}
				if w.Code != want || strings.Contains(w.Body.String(), "Current organization") {
					t.Fatal("failed authority disclosed a view", w.Code, w.Body.String())
				}
			})
		}
	}
}

func TestCookieReadProfilesSelectionMiddlewareAndRate(t *testing.T) {
	for _, profile := range []string{"passkey", "oauth"} {
		t.Run(profile, func(t *testing.T) {
			f := newCookieReadFixture(t, profile)
			feature := cookieFeature(t, f, true, false, nil)
			h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Cookie read", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			scheme := "OrganizationPasskeyCookie"
			if profile == "oauth" {
				scheme = "OrganizationOAuthCookie"
			}
			if !strings.Contains(string(doc.JSON()), `"`+scheme+`"`) || strings.Contains(string(doc.JSON()), `"OrganizationBearer"`) || strings.Contains(string(doc.JSON()), "/v1/organization/member/list") {
				t.Fatal("selected wire exposed incorrect credentials or operations")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, f.request("/v1/organization/member/list?organizationID=organization-a"))
			if w.Code != 404 {
				t.Fatal("disabled read exposed")
			}
			legacy, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.base.c, Get: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature, legacy}}); err == nil {
				t.Fatal("colliding profiles composed")
			}
			middleware := []identityhttp.MiddlewareDescriptor{{Owner: "organization", Middleware: identityhttp.Middleware{Name: "read-custody", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r.Header.Set("Cookie", "__Host-organization_session=replacement")
					r.Host = "other.example"
					r.URL.RawQuery = "organizationID=other"
					next.ServeHTTP(w, r)
				})
			}}}}
			h, err = identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{cookieFeature(t, f, true, false, middleware)}})
			if err != nil {
				t.Fatal(err)
			}
			w = serve(t, h, f.request("/v1/organization/get?organizationID=organization-a"))
			if w.Code != 200 || f.lastOrg != "organization-a" || f.lastTenant != "tenant-a" {
				t.Fatal("middleware changed original custody", w.Code)
			}
			f = newCookieReadFixture(t, profile)
			h = cookieHandler(t, f)
			for i := 0; i < 100; i++ {
				w = serve(t, h, f.request("/v1/organization/get?organizationID=organization-a"))
				if w.Code != 200 {
					t.Fatal("early safe denial", i, w.Code)
				}
			}
			w = serve(t, h, f.request("/v1/organization/member/list?organizationID=organization-a"))
			if w.Code != 429 || w.Header().Get("Retry-After") == "" || f.calls != 100 {
				t.Fatal("shared rate budget lost", w.Code)
			}
		})
	}
}
