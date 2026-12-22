package organizationhttp_test

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
)

// roleDirectoryPort drives the real storage-neutral organization core over a
// fake repository, so entries carry actual native provenance. change lets a
// test corrupt a native page after the core returns it.
type roleDirectoryPort struct {
	f       *fixture
	core    *organization.Service
	request organization.RoleDirectoryRequest
	calls   int
	err     error
	change  func(*organization.RoleDirectoryPage)
	roles   []organization.DynamicRole
}

func (p *roleDirectoryPort) ListRoleDirectory(ctx context.Context, r organization.RoleDirectoryRequest) (organization.RoleDirectoryPage, error) {
	p.calls++
	p.request = r
	if p.err != nil {
		return organization.RoleDirectoryPage{}, p.err
	}
	page, err := p.core.ListRoleDirectory(ctx, r)
	if err == nil && p.change != nil {
		p.change(&page)
	}
	return page, err
}

type roleDirectoryRepository struct{ p *roleDirectoryPort }

func (r roleDirectoryRepository) view(q organization.RoleDirectoryQuery) organization.View {
	return organization.View{
		Organization: organization.Organization{ID: q.OrganizationID, TenantID: q.TenantID, Name: "Native organization", Slug: "native-org", Version: 3, Active: true},
		Actor:        organization.Member{OrganizationID: q.OrganizationID, TenantID: q.TenantID, UserID: q.ActorID, Role: organization.RoleOwner, Version: 1, AuthorizationVersion: 1, Active: true},
	}
}
func (r roleDirectoryRepository) Read(context.Context, organization.Query) (organization.View, error) {
	return organization.View{}, organization.ErrUnavailable
}
func (r roleDirectoryRepository) ReadRoleDirectory(_ context.Context, q organization.RoleDirectoryQuery) (organization.View, error) {
	v := r.view(q)
	v.DynamicRoles = slices.Clone(r.p.roles)
	if q.OrganizationID != "organization-a" {
		// Every other organization holds the same roles under its own scope.
		for i := range v.DynamicRoles {
			v.DynamicRoles[i].OrganizationID = q.OrganizationID
		}
	}
	return v, nil
}

type allowPolicy struct{}

func (allowPolicy) Decide(_ context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if d.Request.Action != authorization.Action(organization.ListDynamicRoles) {
		return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
	}
	return authorization.Decision{Outcome: authorization.Allow, Revision: d.PolicyRevision}, nil
}

func roleDirectoryFixture(t testing.TB) (*fixture, *roleDirectoryPort, *roleCRUDPort, *identityhttp.Feature) {
	t.Helper()
	f := newFixture(t)
	p := &roleDirectoryPort{f: f}
	for _, id := range []organization.ID{"auditor", "reader"} {
		p.roles = append(p.roles, organization.DynamicRole{ID: id, OrganizationID: "organization-a", TenantID: "tenant-a", Name: "Role " + string(id), Version: 2, Statements: []organization.RoleStatement{{PermissionID: "read", ResourceID: "document-a", Effect: authorization.Allow}, {PermissionID: "read", ResourceID: "document-b", Effect: authorization.Deny}}})
	}
	core, err := organization.NewService(f.c.Sessions, roleDirectoryRepository{p}, allowPolicy{}, organization.Config{
		Clock: testClock(func() time.Time { return f.now }), MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1,
		MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil },
		DynamicRoles: organization.DynamicRoleConfig{Version: 1, MaximumRoles: 100, Catalog: []organization.Permission{{ID: "read", Action: "document.read", ResourceType: "document"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p.core = core
	lister := &roleCRUDPort{teamMembershipPort: &teamMembershipPort{native: f.port}}
	f.c.Service, f.c.Invitations, f.c.AdminRate = nil, nil, nil
	f.c.RoleLister, f.c.RoleDirectory = lister, p
	feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, RoleList: true})
	if err != nil {
		t.Fatal(err)
	}
	return f, p, lister, &feature
}

func roleDirectoryServe(t *testing.T, f *fixture, feature *identityhttp.Feature, query string) (int, string) {
	t.Helper()
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{*feature}})
	if err != nil {
		t.Fatal(err)
	}
	r := request(f, "/v1/organization/role/list?"+query, "", false)
	w := serve(t, h, r)
	return w.Code, w.Body.String()
}

func TestRoleDirectoryListsStaticThenCustomRolesWithNativeCursor(t *testing.T) {
	f, p, lister, feature := roleDirectoryFixture(t)
	code, body := roleDirectoryServe(t, f, feature, "organizationID=organization-a&limit=4")
	var out organizationhttp.RoleDirectoryResponse
	if code != 200 || json.Unmarshal([]byte(body), &out) != nil || out.OrganizationVersion != 3 || out.PolicyID != "organization" || out.PolicyVersion != 1 || len(out.Roles) != 4 || out.NextCursor == "" {
		t.Fatal("static and custom role page", code, body)
	}
	for i, role := range []organization.Role{organization.RoleAdministrator, organization.RoleMember, organization.RoleOwner} {
		entry := out.Roles[i]
		if entry.Kind != "static" || entry.Static == nil || entry.Dynamic != nil || entry.Static.Role != role || entry.Static.PolicyID != "organization" || entry.Static.PolicyVersion != 1 {
			t.Fatal("static role entry", i, body)
		}
	}
	custom := out.Roles[3]
	if custom.Kind != "dynamic" || custom.Static != nil || custom.Dynamic == nil || custom.Dynamic.ID != "auditor" || custom.Dynamic.Version != 2 || len(custom.Dynamic.Statements) != 2 || custom.Dynamic.Statements[1].Effect != "deny" {
		t.Fatal("custom role entry", body)
	}
	if lister.native.calls != 0 || p.calls != 1 || p.request.Limit != 4 || p.request.Cursor != "" || p.request.OrganizationID != "organization-a" {
		t.Fatal("role directory selection or bounds changed")
	}
	code, body = roleDirectoryServe(t, f, feature, "organizationID=organization-a&limit=4&cursor="+url.QueryEscape(out.NextCursor))
	var next organizationhttp.RoleDirectoryResponse
	if code != 200 || json.Unmarshal([]byte(body), &next) != nil || len(next.Roles) != 1 || next.NextCursor != "" || next.Roles[0].Dynamic == nil || next.Roles[0].Dynamic.ID != "reader" || string(p.request.Cursor) != out.NextCursor {
		t.Fatal("native continuation", code, body)
	}
	if strings.Contains(body, "tenant-a") || strings.Contains(body, "user-a") {
		t.Fatal("role directory disclosed scope or actor")
	}
}

func TestRoleDirectoryRejectsCursorReplayedOnAnotherOrganization(t *testing.T) {
	f, p, _, feature := roleDirectoryFixture(t)
	code, body := roleDirectoryServe(t, f, feature, "organizationID=organization-a&limit=1")
	var out organizationhttp.RoleDirectoryResponse
	if code != 200 || json.Unmarshal([]byte(body), &out) != nil || out.NextCursor == "" {
		t.Fatal("first page", code, body)
	}
	code, body = roleDirectoryServe(t, f, feature, "organizationID=organization-b&limit=1&cursor="+url.QueryEscape(out.NextCursor))
	if code != 400 || strings.Contains(body, `"roles"`) || p.calls != 2 {
		t.Fatal("organization A cursor admitted on organization B", code, body)
	}
}

// The transport re-checks every entry's tenant, organization and dynamic
// metadata (roleDirectoryResponse). go-organization exposes no constructor for
// RoleDirectoryEntry, so a hand-built foreign-scope page cannot be injected;
// these tests reach those checks only through pages the real core produced,
// which already reject foreign custom roles before the transport sees them.
func TestRoleDirectoryRejectsClosedQueryBeforeAuthority(t *testing.T) {
	for _, query := range []string{"", "organizationID=organization-a", "organizationID=organization-a&limit=0", "organizationID=organization-a&limit=201", "organizationID=organization-a&limit=01", "organizationID=organization-a&limit=1&limit=2", "organizationID=organization-a&limit=1&cursor=", "organizationID=organization-a&limit=1&cursor=%00", "organizationID=organization-a&limit=1&cursor=" + strings.Repeat("a", 513), "organizationID=organization-a&limit=1&roleID=reader", "organizationID=organization-a&limit=1&tenantID=other"} {
		f, p, _, feature := roleDirectoryFixture(t)
		if code, _ := roleDirectoryServe(t, f, feature, query); code != 400 || p.calls != 0 || f.reads.Load() != 0 {
			t.Fatal("invalid role directory query reached authority", query, code)
		}
	}
	f, p, _, feature := roleDirectoryFixture(t)
	if code, _ := roleDirectoryServe(t, f, feature, "organizationID=organization-a&limit=200"); code != 200 || p.calls != 1 {
		t.Fatal("maximum native page limit rejected", code)
	}
}

func TestRoleDirectoryWithholdsEntireMalformedOrLateResult(t *testing.T) {
	for _, mode := range []string{"org-epoch", "policy", "policy-version", "static-policy", "count", "order", "duplicate", "cursor-short", "cursor-bytes", "custom-scope", "custom-name", "expired", "forbidden", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			f, p, _, feature := roleDirectoryFixture(t)
			p.change = func(page *organization.RoleDirectoryPage) {
				switch mode {
				case "org-epoch":
					page.OrganizationVersion = 0
				case "policy":
					page.PolicyID = ""
				case "policy-version":
					page.PolicyVersion = 0
				case "static-policy":
					page.PolicyVersion = 2
				case "count":
					page.Roles = append(page.Roles, page.Roles[0])
				case "order":
					page.Roles[0], page.Roles[1] = page.Roles[1], page.Roles[0]
				case "duplicate":
					page.Roles[1] = page.Roles[0]
				case "cursor-short":
					page.Roles = page.Roles[:2]
				case "cursor-bytes":
					page.NextCursor = "bad\ncursor"
				case "expired":
					f.now = f.now.Add(20 * time.Second)
				}
			}
			switch mode {
			case "custom-scope":
				p.roles[0].TenantID = "other"
			case "custom-name":
				p.roles[0].Name = "bad\nname"
			case "forbidden":
				p.err = organization.ErrForbidden
			case "unavailable":
				p.err = organization.ErrUnavailable
			}
			code, body := roleDirectoryServe(t, f, feature, "organizationID=organization-a&limit=4")
			want := 503
			if mode == "forbidden" || mode == "custom-scope" || mode == "custom-name" {
				want = 403
			}
			if code != want || strings.Contains(body, `"roles"`) {
				t.Fatal("malformed or late role directory disclosed", code, body)
			}
		})
	}
}

func TestRoleDirectoryWireDescribesKindTaggedPage(t *testing.T) {
	_, _, _, feature := roleDirectoryFixture(t)
	var definition map[string]any
	if len(feature.Operations()) != 1 || json.Unmarshal(feature.Operations()[0].Wire.Definition, &definition) != nil {
		t.Fatal("role directory wire missing")
	}
	wire := string(feature.Operations()[0].Wire.Definition)
	for _, want := range []string{`"const":"static"`, `"const":"dynamic"`, `"policyVersion"`, `"maximum":200`, `"maxLength":512`, `"operationId":"identity.organization.role.list"`} {
		if !strings.Contains(wire, want) {
			t.Fatal("role directory wire lacks", want)
		}
	}
	f := newFixture(t)
	f.c.Service, f.c.Invitations, f.c.AdminRate = nil, nil, nil
	f.c.RoleLister = &roleCRUDPort{teamMembershipPort: &teamMembershipPort{native: f.port}}
	custom, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, RoleList: true})
	if err != nil || strings.Contains(string(custom.Operations()[0].Wire.Definition), `"const":"static"`) {
		t.Fatal("custom-only role list changed without RoleDirectory", err)
	}
}
