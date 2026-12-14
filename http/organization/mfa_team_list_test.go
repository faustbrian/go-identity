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

	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// Transport custody and disclosure only. Genuine completed-MFA/native team
// membership authority is separately exercised by the Reference composition.
type mfaTeamListPort struct {
	last          organization.MFAPasswordListMyTeamsRequest
	calls         int
	view          organization.View
	err           error
	after         func()
	untilCanceled bool
}

func (p *mfaTeamListPort) ListMyTeams(ctx context.Context, r organization.MFAPasswordListMyTeamsRequest) (organization.View, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded native team list")
	}
	p.calls++
	p.last = r
	if p.untilCanceled {
		<-ctx.Done()
	}
	if p.after != nil {
		p.after()
	}
	return p.view, p.err
}

func newMFATeamListPort(f *mfaReadFixture) *mfaTeamListPort {
	view := f.port.view
	view.Teams = []organization.Team{{ID: "team-b", OrganizationID: "organization-a", TenantID: "tenant-a", Name: "Current own team", Version: 5}}
	view.NextTeamCursor = "team-b"
	return &mfaTeamListPort{view: view}
}

func mfaTeamListFeature(t testing.TB, f *mfaReadFixture, p *mfaTeamListPort, middleware []identityhttp.MiddlewareDescriptor) identityhttp.Feature {
	t.Helper()
	c := f.config
	c.Reader = nil
	feature, err := organizationhttp.NewMFAPasswordTeamListFeatureWithMiddleware(organizationhttp.MFAPasswordTeamListFeatureConfig{Config: c, Lister: p}, middleware)
	if err != nil {
		t.Fatal(err)
	}
	return feature
}

func mfaTeamListHandler(t testing.TB, f *mfaReadFixture, p *mfaTeamListPort) http.Handler {
	t.Helper()
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{mfaTeamListFeature(t, f, p, nil)}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

const mfaTeamListPath = "/v1/organization/team/list-mine?organizationID=organization-a&limit=1&cursor=team-a"

func TestMFAPasswordTeamListPreservesCookiePageAndSafeProjection(t *testing.T) {
	f := newMFAReadFixture(t)
	p := newMFATeamListPort(f)
	h := mfaTeamListHandler(t, f, p)
	w := serve(t, h, f.request(mfaTeamListPath))
	var got organizationhttp.TeamListResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.OrganizationVersion != 3 || len(got.Teams) != 1 || got.Teams[0].ID != "team-b" || got.Teams[0].Version != 5 || got.NextCursor != "team-b" {
		t.Fatal("current own-team page lost native metadata or cursor", w.Code, w.Body.String())
	}
	if p.calls != 1 || p.last.TenantID != "tenant-a" || p.last.OrganizationID != "organization-a" || p.last.Credential.Kind() != session.CredentialCookie || p.last.Cursor != "team-a" || p.last.Limit != 1 || p.last.CorrelationID != string(organization.ListMyTeams) || f.port.calls != 0 {
		t.Fatal("team page changed exact cookie, organization or current-self selectors")
	}
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	digest, err := p.last.Credential.Digest(key, "tenant-a")
	spec, _ := f.record.Bindings()
	if err != nil || digest != spec.Lookup {
		t.Fatal("team page replaced the original cookie credential")
	}
	for _, private := range []string{f.base.wire, "tenantID", "userID", "membership", "authority", "factor-a", "credential", "Current organization"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("team page exposed private or unnecessary metadata")
		}
	}
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("safe read issued a credential or lost response protection")
	}
	p.view.Teams, p.view.NextTeamCursor = nil, ""
	w = serve(t, h, f.request(mfaTeamListPath))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"teams":[]`) || strings.Contains(w.Body.String(), "nextCursor") {
		t.Fatal("empty final own-team page lost canonical array", w.Code)
	}
}

func TestMFAPasswordTeamListRejectsClosedEnvelopeBeforeOwners(t *testing.T) {
	for _, query := range []string{
		"organizationID=organization-a", "organizationID=organization-a&limit=0", "organizationID=organization-a&limit=101", "organizationID=organization-a&limit=01",
		"organizationID=organization-a&limit=1&cursor=", "organizationID=organization-a&limit=1&limit=2", "organizationID=organization-a&organizationID=other&limit=1",
		"organizationID=organization-a&limit=1&userID=other", "organizationID=organization-a&limit=1&tenantID=other", "organizationID=organization-a&limit=1&teamID=other", "limit=1",
	} {
		t.Run(query, func(t *testing.T) {
			f := newMFAReadFixture(t)
			p := newMFATeamListPort(f)
			h := mfaTeamListHandler(t, f, p)
			before := f.base.reads.Load()
			w := serve(t, h, f.request("/v1/organization/team/list-mine?"+query))
			if w.Code != 400 || p.calls != 0 || f.base.reads.Load() != before {
				t.Fatal("noncanonical own-team query reached authority", w.Code)
			}
		})
	}
	for name, change := range map[string]func(*http.Request){
		"bearer":         func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") },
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
		t.Run(name, func(t *testing.T) {
			f := newMFAReadFixture(t)
			p := newMFATeamListPort(f)
			h := mfaTeamListHandler(t, f, p)
			r := f.request(mfaTeamListPath)
			change(r)
			before := f.base.reads.Load()
			w := serve(t, h, r)
			if w.Code < 400 || p.calls != 0 || f.base.reads.Load() != before {
				t.Fatal("alternate transport reached team authority", w.Code)
			}
		})
	}
}

func TestMFAPasswordTeamListWithholdsUnsafeNativePage(t *testing.T) {
	for _, boundary := range []string{"tenant", "organization", "actor", "inactive", "foreign-team", "repeated-team", "past-cursor", "cursor", "oversized"} {
		t.Run(boundary, func(t *testing.T) {
			f := newMFAReadFixture(t)
			p := newMFATeamListPort(f)
			limit := "1"
			switch boundary {
			case "tenant":
				p.view.Organization.TenantID = "other"
			case "organization":
				p.view.Organization.ID = "other"
			case "actor":
				p.view.Actor.UserID = "other"
			case "inactive":
				p.view.Actor.Active = false
			case "foreign-team":
				p.view.Teams[0].OrganizationID = "other"
			case "repeated-team":
				p.view.Teams = append(p.view.Teams, p.view.Teams[0])
				limit = "2"
			case "past-cursor":
				p.view.Teams[0].ID = "team-a"
			case "cursor":
				p.view.NextTeamCursor = "other"
			case "oversized":
				p.view.Teams = append(p.view.Teams, p.view.Teams[0])
			}
			w := serve(t, mfaTeamListHandler(t, f, p), f.request("/v1/organization/team/list-mine?organizationID=organization-a&limit="+limit+"&cursor=team-a"))
			if w.Code != 503 || strings.Contains(w.Body.String(), "Current own team") {
				t.Fatal("incoherent native team page disclosed output", w.Code)
			}
		})
	}
}

func TestMFAPasswordTeamListCurrentAdmissionAndOriginalDeadline(t *testing.T) {
	for _, mode := range []string{"inactive", "factor epoch", "password only", "native forbidden", "native unavailable", "expired", "cancelled", "safe unavailable", "panic", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			f := newMFAReadFixture(t)
			p := newMFATeamListPort(f)
			h := mfaTeamListHandler(t, f, p)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want, beforeNative := 503, false
			switch mode {
			case "inactive":
				f.base.inactive, beforeNative, want = true, true, 403
			case "factor epoch":
				vector, _ := f.current.Bindings()
				vector.Factor.Binding.Version++
				f.current, _ = session.NewAuthoritySnapshot(vector)
				beforeNative, want = true, 403
			case "password only":
				token, _ := session.ParseToken(f.base.wire)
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
				p.after = func() { panic("synthetic private team failure") }
			case "deadline":
				p.untilCanceled = true
				var deadlineCancel context.CancelFunc
				ctx, deadlineCancel = context.WithTimeout(ctx, 30*time.Millisecond)
				defer deadlineCancel()
			}
			w := serve(t, h, f.request(mfaTeamListPath).WithContext(ctx))
			var failure map[string]string
			if w.Code != want || json.Unmarshal(w.Body.Bytes(), &failure) != nil || len(failure) != 1 || failure["error"] == "" || strings.Contains(w.Body.String(), "Current own team") {
				t.Fatal("withdrawn or failed authority disclosed own teams", w.Code)
			}
			if beforeNative && p.calls != 0 {
				t.Fatal("withdrawn admission reached native team list")
			}
		})
	}
}

func TestMFAPasswordTeamListSelectionAndWire(t *testing.T) {
	f := newMFAReadFixture(t)
	p := newMFATeamListPort(f)
	feature := mfaTeamListFeature(t, f, p, nil)
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "MFA current own teams", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	r := f.request(mfaTeamListPath)
	w := serve(t, h, r)
	if w.Code != 200 {
		t.Fatal("standalone documented team list rejected a safe read without CSRF", w.Code)
	}
	assertWireResponse(t, doc.JSON(), r, w)
	var shape struct {
		Paths      map[string]json.RawMessage
		Components struct{ SecuritySchemes map[string]json.RawMessage }
	}
	if json.Unmarshal(doc.JSON(), &shape) != nil || len(shape.Paths) != 1 || shape.Paths["/v1/organization/team/list-mine"] == nil || len(shape.Components.SecuritySchemes) != 1 || shape.Components.SecuritySchemes["OrganizationMFAPasswordCookie"] == nil || strings.Contains(string(doc.JSON()), "OrganizationBearer") {
		t.Fatal("standalone team list advertised a sibling, alias or alternate credential")
	}
	for _, path := range []string{"get?organizationID=organization-a", "list?limit=1", "team/list?organizationID=organization-a&limit=1", "team/member-list?organizationID=organization-a&teamID=team-b&limit=1"} {
		if w := serve(t, h, f.request("/v1/organization/"+path)); w.Code != 404 {
			t.Fatal("standalone team list enabled an unselected operation", path, w.Code)
		}
	}
	legacyFixture, legacyPort, legacyHandler := teamMembershipFixture(t, organization.ListMyTeams)
	if w := serve(t, legacyHandler, request(legacyFixture, "/v1/organization/team/list-mine?organizationID=organization-a&limit=1", "", false)); w.Code != 200 {
		t.Fatal("existing bearer team-list selection changed", w.Code)
	}
	legacyConfig := legacyFixture.c
	legacyConfig.MyTeamLister = legacyPort
	legacy, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: legacyConfig, TeamListMine: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{legacy, feature}}); err == nil {
		t.Fatal("bearer and MFA profiles selected the same canonical operation")
	}
}

func TestMFAPasswordTeamListRequiresSelectedOwnersAndRedactsConfig(t *testing.T) {
	f := newMFAReadFixture(t)
	for _, mode := range []string{"lister", "typed nil lister", "sessions", "rate", "cookie", "clock", "duration"} {
		t.Run(mode, func(t *testing.T) {
			config := organizationhttp.MFAPasswordTeamListFeatureConfig{Config: f.config, Lister: newMFATeamListPort(f)}
			switch mode {
			case "lister":
				config.Lister = nil
			case "typed nil lister":
				config.Lister = (*mfaTeamListPort)(nil)
			case "sessions":
				config.Config.Sessions = nil
			case "rate":
				config.Config.SafeRate = nil
			case "cookie":
				config.Config.Cookie = session.CookiePolicy{}
			case "clock":
				config.Config.Now = nil
			case "duration":
				config.Config.MaximumDuration = 0
			}
			if _, err := organizationhttp.NewMFAPasswordTeamListFeature(config); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("missing selected team-list owner accepted", err)
			}
		})
	}
	config := organizationhttp.MFAPasswordTeamListFeatureConfig{Config: f.config, Lister: newMFATeamListPort(f)}
	if strings.Contains(fmt.Sprintf("%+v", config), "__Host-organization_session") {
		t.Fatal("configuration formatting disclosed cookie policy")
	}
	if _, err := json.Marshal(config); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("configuration exported runtime owners", err)
	}
}

func TestMFAPasswordTeamListSharesSafeRateAndFrozenCustody(t *testing.T) {
	t.Run("shared safe", func(t *testing.T) {
		f := newMFAReadFixture(t)
		p := newMFATeamListPort(f)
		reads := mfaReadHandler(t, f)
		teams := mfaTeamListHandler(t, f, p)
		for i := 0; i < 100; i++ {
			if w := serve(t, reads, f.request("/v1/organization/get?organizationID=organization-a")); w.Code != 200 {
				t.Fatal("early safe denial", i, w.Code)
			}
		}
		w := serve(t, teams, f.request(mfaTeamListPath))
		if w.Code != 429 || p.calls != 0 || w.Header().Get("Retry-After") == "" {
			t.Fatal("team list escaped the shared safe budget", w.Code)
		}
	})
	for _, late := range []bool{false, true} {
		t.Run(map[bool]string{false: "frozen custody", true: "original expiry"}[late], func(t *testing.T) {
			f := newMFAReadFixture(t)
			p := newMFATeamListPort(f)
			middleware := []identityhttp.MiddlewareDescriptor{{Owner: "organization", Middleware: identityhttp.Middleware{Name: "team-list-custody", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if late {
						f.base.now = f.base.now.Add(20 * time.Second)
					}
					r.Header.Set("Cookie", "__Host-organization_session=synthetic")
					r.Host = "other.example"
					r.URL.RawQuery = "organizationID=other&limit=100&cursor=other"
					next.ServeHTTP(w, r)
				})
			}}}}
			h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{mfaTeamListFeature(t, f, p, middleware)}})
			if err != nil {
				t.Fatal(err)
			}
			w := serve(t, h, f.request(mfaTeamListPath))
			if late {
				if w.Code != 503 || p.calls != 0 {
					t.Fatal("middleware renewed original team-read validity", w.Code)
				}
				return
			}
			if w.Code != 200 || p.last.OrganizationID != "organization-a" || p.last.TenantID != "tenant-a" || p.last.Cursor != "team-a" || p.last.Limit != 1 {
				t.Fatal("middleware replaced frozen team-list custody", w.Code)
			}
		})
	}
}
