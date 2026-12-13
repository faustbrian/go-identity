package organizationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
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

// The native read boundary is separately exercised with actual committed OTP
// sessions in reference/organization_mfa_read_integration_test.go. This finite
// transport double observes exact credential/query custody and safe projection.
type mfaReadPort struct {
	last          organization.MFAPasswordReadRequest
	calls         int
	view          organization.View
	err           error
	after         func()
	untilCanceled bool
}

func (p *mfaReadPort) Get(ctx context.Context, r organization.MFAPasswordReadRequest) (organization.View, error) {
	p.calls++
	p.last = r
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded organization read")
	}
	if p.untilCanceled {
		<-ctx.Done()
	}
	if p.after != nil {
		p.after()
	}
	return p.view, p.err
}
func (p *mfaReadPort) ListMembers(ctx context.Context, r organization.MFAPasswordReadRequest) (organization.View, error) {
	return p.Get(ctx, r)
}

type mfaReadFixture struct {
	base    *fixture
	config  organizationhttp.MFAPasswordReadConfig
	port    *mfaReadPort
	record  session.Session
	current session.AuthoritySnapshot
}

func newMFAReadFixture(t testing.TB) *mfaReadFixture {
	t.Helper()
	f := newFixture(t)
	token, err := session.ParseToken(f.wire)
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := session.NewCredential(session.CredentialCookie, token)
	got, err := f.c.Sessions.Get(context.Background(), session.GetRequest{TenantID: "tenant-a", Credential: credential})
	if err != nil || !got.Authenticated {
		t.Fatal("fixture session unavailable", err)
	}
	spec, _ := got.Session.Bindings()
	vector, _ := spec.Authority.Bindings()
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor-a", Version: 7}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.ID = auth.ProofID("AwMDAwMDAwMDAwMDAwMDAw")
	spec.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	remember, _ := spec.Remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: "AwMDAwMDAwMDAwMDAwMDAw", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "otp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: spec.IssuedAt, ValidUntil: spec.Authentication.Proof.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFA(spec, factor)
	if err != nil {
		t.Fatal(err)
	}
	port := &mfaReadPort{view: organization.View{Organization: organization.Organization{ID: "organization-a", TenantID: "tenant-a", Name: "Current organization", Slug: "current", Version: 3, Active: true}, Actor: organization.Member{OrganizationID: "organization-a", TenantID: "tenant-a", UserID: "user-a", Role: organization.RoleMember, Version: 2, Active: true}, Members: []organization.Member{{OrganizationID: "organization-a", TenantID: "tenant-a", UserID: "user-b", Role: organization.RoleOwner, Version: 4, Active: true}}, NextCursor: "user-b"}}
	m := &mfaReadFixture{base: f, port: port, record: record, current: spec.Authority}
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	sessions, err := session.NewSessionService(sessionReader(func(ctx context.Context, q session.SessionLookup) (session.SessionObservation, error) {
		f.reads.Add(1)
		return session.SessionObservation{Session: m.record, Current: m.current, Active: !f.inactive, ReadStartedAt: f.now, ValidUntil: f.now.Add(20 * time.Second)}, nil
	}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: testClock(func() time.Time { return f.now }), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-organization_session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	m.config = organizationhttp.MFAPasswordReadConfig{Network: f.c.Network, Sessions: sessions, Reader: port, SafeRate: f.c.SafeRate, Cookie: cookie, Now: f.c.Now, MaximumDuration: 2 * time.Second}
	return m
}

func (f *mfaReadFixture) request(path string) *http.Request {
	r := request(f.base, path, "", false)
	r.Header.Del("Authorization")
	r.AddCookie(&http.Cookie{Name: "__Host-organization_session", Value: f.base.wire})
	return r
}
func mfaReadHandler(t testing.TB, f *mfaReadFixture) http.Handler {
	t.Helper()
	feature, err := organizationhttp.NewMFAPasswordReadFeature(organizationhttp.MFAPasswordReadFeatureConfig{Config: f.config, Get: true, MemberList: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func FuzzMFAPasswordReadEnvelope(f *testing.F) {
	f.Add("organizationID=organization-a", "__Host-organization_session", false)
	f.Add("organizationID=organization-a&limit=1&cursor=user-a", "__Host-organization_session", true)
	f.Add("organizationID=organization-a&limit=0", "__Host-organization_session", true)
	f.Add("organizationID=organization-a", "other_cookie", false)
	f.Fuzz(func(t *testing.T, query, cookieName string, memberList bool) {
		if len(query) > 4096 || len(cookieName) > 256 {
			return
		}
		fixture := newMFAReadFixture(t)
		handler := mfaReadHandler(t, fixture)
		path := "/v1/organization/get"
		if memberList {
			path = "/v1/organization/member/list"
		}
		req := fixture.request(path)
		req.URL.RawQuery = query
		req.Header.Del("Cookie")
		req.AddCookie(&http.Cookie{Name: cookieName, Value: fixture.base.wire})
		w := httptest.NewRecorder()
		reads := fixture.base.reads.Load()
		handler.ServeHTTP(w, req)
		readCalls := fixture.base.reads.Load() - reads
		if readCalls > 1 || fixture.port.calls > 1 {
			t.Fatal("one request repeated an owner call")
		}
		if (w.Code == 400 || req.Header.Get("Cookie") == "") && (readCalls != 0 || fixture.port.calls != 0) {
			t.Fatal("a rejected request envelope reached an owner")
		}
		if strings.Contains(w.Body.String(), fixture.base.wire) || w.Header().Get("Set-Cookie") != "" {
			t.Fatal("read returned credential material")
		}
	})
}

func TestMFAPasswordReadExactCookieAndCurrentProjection(t *testing.T) {
	f := newMFAReadFixture(t)
	h := mfaReadHandler(t, f)
	w := serve(t, h, f.request("/v1/organization/get?organizationID=organization-a"))
	var got organizationhttp.ReadResponse
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || w.Code != 200 || got.Organization.Name != "Current organization" || got.Membership.UserID != "user-a" || got.Members != nil {
		t.Fatal("current safe get projection failed", w.Code, w.Body.String())
	}
	if f.port.last.Credential.Kind() != session.CredentialCookie || f.port.last.TenantID != "tenant-a" || f.port.last.OrganizationID != "organization-a" || f.port.last.Cursor != "" || f.port.last.Limit != 0 || f.port.last.CorrelationID == "" {
		t.Fatal("native request lost exact cookie/read custody")
	}
	f.port.view.Organization.Name = "Changed current organization"
	w = serve(t, h, f.request("/v1/organization/member/list?organizationID=organization-a&limit=1&cursor=user-a"))
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || w.Code != 200 || got.Organization.Name != "Changed current organization" || got.Members == nil || len(*got.Members) != 1 || got.NextCursor != "user-b" || f.port.last.Limit != 1 || f.port.last.Cursor != "user-a" {
		t.Fatal("current bounded member page failed", w.Code, w.Body.String())
	}
	for _, private := range []string{f.base.wire, "factor-a", "credential", "authority", "proof", "ownerCount", "tenantID"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("private read data escaped")
		}
	}
}

func TestMFAPasswordReadRejectsAlternateChannelsBeforeOwners(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"authorization":          func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") },
		"empty authorization":    func(r *http.Request) { r.Header["Authorization"] = []string{""} },
		"duplicate cookie":       func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__Host-organization_session", Value: "other"}) },
		"missing cookie":         func(r *http.Request) { r.Header.Del("Cookie") },
		"query tenant":           func(r *http.Request) { r.URL.RawQuery += "&tenantID=other" },
		"query user":             func(r *http.Request) { r.URL.RawQuery += "&userID=other" },
		"duplicate organization": func(r *http.Request) { r.URL.RawQuery += "&organizationID=other" },
		"get page":               func(r *http.Request) { r.URL.RawQuery += "&limit=1" },
		"key":                    func(r *http.Request) { r.Header.Set("Idempotency-Key", "other") },
		"body":                   func(r *http.Request) { r.Body = http.NoBody; r.ContentLength = 1 },
		"trailer":                func(r *http.Request) { r.Trailer = http.Header{"Cookie": []string{"other"}} },
		"plaintext":              func(r *http.Request) { r.TLS = nil },
		"unknown host":           func(r *http.Request) { r.Host = "other.example" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newMFAReadFixture(t)
			h := mfaReadHandler(t, f)
			r := f.request("/v1/organization/get?organizationID=organization-a")
			change(r)
			before := f.base.reads.Load()
			w := serve(t, h, r)
			if w.Code == 200 || f.port.calls != 0 || f.base.reads.Load() != before {
				t.Fatal("invalid read reached an owner", w.Code)
			}
		})
	}
	for _, query := range []string{"limit=0", "limit=101", "limit=01", "limit=1&limit=2", "cursor=", "cursor=a&cursor=b", "unexpected=x"} {
		t.Run(query, func(t *testing.T) {
			f := newMFAReadFixture(t)
			w := serve(t, mfaReadHandler(t, f), f.request("/v1/organization/member/list?organizationID=organization-a&"+query))
			if w.Code != 400 || f.port.calls != 0 {
				t.Fatal("invalid page admitted", w.Code)
			}
		})
	}
}

func TestMFAPasswordReadDeniesWrongScopesAndLateOrInvalidViews(t *testing.T) {
	for _, scope := range []string{"inactive", "single factor", "stale factor", "passkey MFA", "foreign tenant", "wrong credential"} {
		t.Run(scope, func(t *testing.T) {
			f := newMFAReadFixture(t)
			switch scope {
			case "inactive":
				f.base.inactive = true
			case "single factor":
				token, _ := session.ParseToken(f.base.wire)
				cred, _ := session.NewCredential(session.CredentialCookie, token)
				got, _ := f.base.c.Sessions.Get(context.Background(), session.GetRequest{TenantID: "tenant-a", Credential: cred})
				f.record = got.Session
				spec, _ := got.Session.Bindings()
				f.current = spec.Authority
			case "stale factor":
				v, _ := f.current.Bindings()
				v.Factor.Binding.Version++
				f.current, _ = session.NewAuthoritySnapshot(v)
			case "passkey MFA":
				spec, _ := f.record.Bindings()
				vector, _ := spec.Authority.Bindings()
				vector.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey-a", Version: 1}}
				spec.Authority, _ = session.NewAuthoritySnapshot(vector)
				spec.Authentication.Proof.Method = "passkey"
				spec.Authentication.Proof.Purpose = session.PasskeyMFAPrimaryPurpose
				spec.Authentication.Proof.Assurance = auth.AssurancePhishingResistant
				var err error
				f.record, err = session.NewSessionWithPasskeyMFA(spec, f.record.MFAAuthentication())
				if err != nil {
					t.Fatal(err)
				}
				f.current = spec.Authority
			case "foreign tenant":
				spec, _ := f.record.Bindings()
				spec.TenantID, spec.Authentication.Proof.Tenant = "other", "other"
				var err error
				f.record, err = session.NewSessionWithPasswordMFA(spec, f.record.MFAAuthentication())
				if err != nil {
					t.Fatal(err)
				}
			case "wrong credential":
				token, err := session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
				f.base.wire, _ = token.Reveal()
			}
			w := serve(t, mfaReadHandler(t, f), f.request("/v1/organization/get?organizationID=organization-a"))
			if w.Code != 403 || f.port.calls != 0 {
				t.Fatal("wrong session scope reached native read", w.Code)
			}
		})
	}
	for _, boundary := range []string{"tenant", "organization", "actor", "native denied", "late", "unordered page", "cursor", "over limit"} {
		t.Run(boundary, func(t *testing.T) {
			f := newMFAReadFixture(t)
			switch boundary {
			case "tenant":
				f.port.view.Organization.TenantID = "other"
			case "organization":
				f.port.view.Organization.ID = "other"
			case "actor":
				f.port.view.Actor.UserID = "other"
			case "native denied":
				f.port.err = organization.ErrForbidden
			case "late":
				f.port.after = func() { f.base.now = f.base.now.Add(20 * time.Second) }
			case "unordered page":
				f.port.view.Members = append(f.port.view.Members, f.port.view.Members[0])
			case "cursor":
				f.port.view.NextCursor = "other"
			case "over limit":
				f.port.view.Members = append(f.port.view.Members, organization.Member{TenantID: "tenant-a", OrganizationID: "organization-a", UserID: "user-c", Role: organization.RoleMember, Version: 1, Active: true})
				f.port.view.NextCursor = "user-c"
			}
			limit := "1"
			if boundary == "unordered page" {
				limit = "2"
			}
			w := serve(t, mfaReadHandler(t, f), f.request("/v1/organization/member/list?organizationID=organization-a&limit="+limit))
			want := 503
			if boundary == "native denied" {
				want = 403
			}
			if w.Code != want || strings.Contains(w.Body.String(), "Current organization") {
				t.Fatal("failed/late read disclosed a view", w.Code, w.Body.String())
			}
		})
	}
}

func TestMFAPasswordReadSelectionAndCookieOpenAPI(t *testing.T) {
	f := newMFAReadFixture(t)
	for _, mutate := range []func(*organizationhttp.MFAPasswordReadConfig){func(c *organizationhttp.MFAPasswordReadConfig) { c.Reader = nil }, func(c *organizationhttp.MFAPasswordReadConfig) { c.Sessions = nil }, func(c *organizationhttp.MFAPasswordReadConfig) { c.SafeRate = nil }, func(c *organizationhttp.MFAPasswordReadConfig) { c.Cookie = session.CookiePolicy{} }, func(c *organizationhttp.MFAPasswordReadConfig) { c.MaximumDuration = 0 }} {
		c := f.config
		mutate(&c)
		if _, err := organizationhttp.NewMFAPasswordReadFeature(organizationhttp.MFAPasswordReadFeatureConfig{Config: c, Get: true}); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("invalid selected dependency accepted", err)
		}
	}
	feature, err := organizationhttp.NewMFAPasswordReadFeature(organizationhttp.MFAPasswordReadFeatureConfig{Config: f.config, Get: true})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "MFA organization reads", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc.JSON()), `"OrganizationMFAPasswordCookie"`) || !strings.Contains(string(doc.JSON()), `"__Host-organization_session"`) || strings.Contains(string(doc.JSON()), `"OrganizationBearer"`) || strings.Contains(string(doc.JSON()), `/v1/organization/member/list`) {
		t.Fatal("selected cookie document has wrong auth/disabled visibility")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, f.request("/v1/organization/member/list?organizationID=organization-a"))
	if w.Code != 404 {
		t.Fatal("disabled member list exposed")
	}
	legacy, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.base.c, Get: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature, legacy}}); err == nil {
		t.Fatal("duplicate credential profiles accepted on same route")
	}
	if _, err := organizationhttp.NewMFAPasswordReadFeature(organizationhttp.MFAPasswordReadFeatureConfig{Config: f.config}); err == nil {
		t.Fatal("empty selection accepted")
	}
}

func TestMFAPasswordReadMiddlewareRetainsOriginalCustodyAndExpiry(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(map[bool]string{false: "frozen custody", true: "original expiry"}[late], func(t *testing.T) {
			f := newMFAReadFixture(t)
			middleware := []identityhttp.MiddlewareDescriptor{{Owner: "organization", Middleware: identityhttp.Middleware{Name: "read-custody", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if late {
						f.base.now = f.base.now.Add(20 * time.Second)
					}
					r.Header.Set("Cookie", "__Host-organization_session=replacement")
					r.Host = "other.example"
					r.URL.RawQuery = "organizationID=other"
					w.Header().Set("Set-Cookie", "forbidden=credential")
					w.Header().Set("X-CSRF-Token", "forbidden")
					next.ServeHTTP(w, r)
				})
			}}}}
			feature, err := organizationhttp.NewMFAPasswordReadFeatureWithMiddleware(organizationhttp.MFAPasswordReadFeatureConfig{Config: f.config, Get: true}, middleware)
			if err != nil {
				t.Fatal(err)
			}
			h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			w := serve(t, h, f.request("/v1/organization/get?organizationID=organization-a"))
			if late {
				if w.Code != 503 || f.port.calls != 0 {
					t.Fatal("middleware renewed original validity", w.Code)
				}
				return
			}
			if w.Code != 200 || f.port.last.OrganizationID != "organization-a" || f.port.last.TenantID != "tenant-a" || f.port.last.Credential.Kind() != session.CredentialCookie {
				t.Fatal("middleware replaced frozen read custody", w.Code)
			}
			key, _ := session.NewDigestKey(1, make([]byte, 32))
			digest, err := f.port.last.Credential.Digest(key, "tenant-a")
			spec, _ := f.record.Bindings()
			if err != nil || digest != spec.Lookup {
				t.Fatal("middleware replaced original cookie credential")
			}
		})
	}
}

func TestMFAPasswordReadResponsesConformToExistingWire(t *testing.T) {
	for _, target := range []string{"get", "member/list"} {
		t.Run(target, func(t *testing.T) {
			f := newMFAReadFixture(t)
			feature, err := organizationhttp.NewMFAPasswordReadFeature(organizationhttp.MFAPasswordReadFeatureConfig{Config: f.config, Get: true, MemberList: true})
			if err != nil {
				t.Fatal(err)
			}
			h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "MFA organization reads", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			for _, empty := range []bool{false, true} {
				if empty {
					f.port.view.Members = nil
					f.port.view.NextCursor = ""
				}
				r := f.request("/v1/organization/" + target + "?organizationID=organization-a")
				w := serve(t, h, r)
				if w.Code != 200 {
					t.Fatal("safe current response failed", w.Code)
				}
				assertWireResponse(t, doc.JSON(), r, w)
				if target == "member/list" && (f.port.last.Limit != 100 || empty && !strings.Contains(w.Body.String(), `"members":[]`)) {
					t.Fatal("default page/empty-array contract changed")
				}
			}
			f.port.err = organization.ErrForbidden
			r := f.request("/v1/organization/" + target + "?organizationID=organization-a")
			w := serve(t, h, r)
			if w.Code != 403 {
				t.Fatal("native denial mapping changed")
			}
			assertWireResponse(t, doc.JSON(), r, w)
		})
	}
}

func TestMFAPasswordReadBoundsTimeoutsAndSharedSafeAdmission(t *testing.T) {
	t.Run("earlier caller deadline", func(t *testing.T) {
		f := newMFAReadFixture(t)
		f.port.untilCanceled = true
		h := mfaReadHandler(t, f)
		r := f.request("/v1/organization/get?organizationID=organization-a")
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Millisecond)
		defer cancel()
		w := serve(t, h, r.WithContext(ctx))
		if w.Code != 503 || f.port.calls != 1 || strings.Contains(w.Body.String(), "Current organization") {
			t.Fatal("caller deadline delivered a late view", w.Code)
		}
	})
	t.Run("shared safe limit", func(t *testing.T) {
		f := newMFAReadFixture(t)
		h := mfaReadHandler(t, f)
		for i := 0; i < 100; i++ {
			w := serve(t, h, f.request("/v1/organization/get?organizationID=organization-a"))
			if w.Code != 200 {
				t.Fatal("safe request denied early", i, w.Code)
			}
		}
		w := serve(t, h, f.request("/v1/organization/member/list?organizationID=organization-a"))
		if w.Code != 429 || w.Header().Get("Retry-After") == "" || f.port.calls != 100 {
			t.Fatal("shared safe denial reached native read or lost retry metadata", w.Code)
		}
	})
}
