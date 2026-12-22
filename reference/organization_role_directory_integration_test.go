//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationRoleDirectory(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationRoles: true, organizationRoleDirectory: true, organizationBindings: true, postgresBaseline: true})
}

func proveReferenceOrganizationRoleDirectory(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	member := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages)
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "role-directory-org"), Name: "Role directory", Slug: "role-directory", CorrelationID: "role-directory"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine directory organization creation", err)
	}
	org := created.OrganizationID
	r := organization.RoleDirectoryRequest{Authentication: member.auth, OrganizationID: org, Limit: 200, CorrelationID: "role-directory"}
	if got, err := port.ListRoleDirectory(ctx, r); err == nil || len(got.Roles) != 0 {
		t.Fatal("genuine nonmember obtained directory", err)
	}
	added, err := port.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "role-directory-member"), OrganizationID: org, OrganizationVersion: 1, UserID: member.user, Role: organization.RoleMember, CorrelationID: "role-directory"}, "127.0.0.1")
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine membership admission", err)
	}
	statements := []organization.RoleStatement{{PermissionID: "document-read", ResourceID: "one", Effect: authorization.Allow}, {PermissionID: "document-read", ResourceID: "two", Effect: authorization.Allow}, {PermissionID: "document-read", ResourceID: "two", Effect: authorization.Deny}}
	ids := make([]organization.ID, 2)
	for index := range ids {
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		ids[index] = organization.ID(id)
		result, err := port.CreateDynamicRole(ctx, organization.CreateDynamicRoleOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "role-directory-create-"+string(id)), OrganizationID: org, OrganizationVersion: uint64(2 + index), RoleID: ids[index], Name: strings.Repeat("x", 256), Statements: statements, CorrelationID: "role-directory"}, "127.0.0.1")
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine exact role creation", err)
		}
	}
	assigned, err := port.AssignDynamicRole(ctx, organization.AssignDynamicRoleOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "role-directory-bind"), OrganizationID: org, OrganizationVersion: 4, RoleID: ids[0], RoleVersion: 1, UserID: member.user, OrganizationMemberVersion: 1, CorrelationID: "role-directory"}, "127.0.0.1")
	if err != nil || assigned.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine direct role binding", err)
	}
	r.Authentication = owner.auth
	page, err := port.ListRoleDirectory(ctx, r)
	if err != nil || len(page.Roles) != 5 || page.OrganizationVersion != 5 || page.PolicyID == "" || page.PolicyVersion != 9 || page.NextCursor != "" {
		t.Fatal("genuine role directory missing policy/static/dynamic provenance", err)
	}
	for index, want := range []organization.Role{organization.RoleAdministrator, organization.RoleMember, organization.RoleOwner} {
		static, ok := page.Roles[index].Static()
		if !ok || static.Role != want || static.OrganizationID != org || static.TenantID != owner.auth.TenantID || static.PolicyVersion != page.PolicyVersion {
			t.Fatal("genuine static role policy identity lost")
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for index, id := range ids {
		dynamic, ok := page.Roles[index+3].Dynamic()
		if !ok || dynamic.ID != id || dynamic.Version != 1 || len(dynamic.Name) != 256 || !reflect.DeepEqual(dynamic.Statements, statements) {
			t.Fatal("genuine dynamic statement resource/effect flattened")
		}
	}
	other, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "role-directory-other-org"), Name: "Other role directory", Slug: "role-directory-other", CorrelationID: "role-directory"}, "127.0.0.1")
	if err != nil || other.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine second organization creation", err)
	}
	proveReferenceOrganizationRoleDirectoryHTTP(t, ctx, client, base, owner, member, org, other.OrganizationID, ids)
	r.Limit = 2
	first, err := port.ListRoleDirectory(ctx, r)
	if err != nil || first.NextCursor == "" || len(first.NextCursor) > 512 {
		t.Fatal("genuine scoped directory continuation", err)
	}
	r.Cursor = first.NextCursor
	if next, err := port.ListRoleDirectory(ctx, r); err != nil || len(next.Roles) != 2 || next.Roles[0].Kind() != organization.RoleDirectoryStatic || next.Roles[1].Kind() != organization.RoleDirectoryDynamic {
		t.Fatal("genuine kind-boundary continuation", err)
	}
	for _, variant := range []string{"ordinary-member", "tenant", "organization"} {
		changed := r
		switch variant {
		case "ordinary-member":
			changed.Authentication = member.auth
		case "tenant":
			changed.Authentication.TenantID = "unconfigured-tenant"
		case "organization":
			changed.OrganizationID = ids[0]
		}
		if got, err := port.ListRoleDirectory(ctx, changed); err == nil || len(got.Roles) != 0 || got.PolicyVersion != 0 || got.NextCursor != "" {
			t.Fatal("genuine directory scope denial leaked role provenance", variant, err)
		}
	}
	for _, resource := range []string{"one", "two"} {
		want := authorization.Allow
		if resource == "two" {
			want = authorization.Deny
		}
		d, err := port.CheckPermission(ctx, organization.PermissionCheckRequest{Authentication: member.auth, OrganizationID: org, OrganizationVersion: 5, Action: "document.read", ResourceType: "document", ResourceID: authorization.ResourceID(resource), CorrelationID: "role-directory-check"})
		if err != nil || d.Outcome != want {
			t.Fatal("directory changed original resource-scoped deny precedence", resource, err)
		}
	}
	updated, err := port.UpdateDynamicRole(ctx, organization.UpdateDynamicRoleOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "role-directory-update"), OrganizationID: org, OrganizationVersion: 5, RoleID: ids[0], RoleVersion: 1, Name: "Current role", Statements: statements, CorrelationID: "role-directory"}, "127.0.0.1")
	if err != nil || updated.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine role update", err)
	}
	if got, err := port.ListRoleDirectory(ctx, r); err == nil || len(got.Roles) != 0 || got.PolicyVersion != 0 {
		t.Fatal("genuine stale role generation resumed", err)
	}
	r.Cursor = ""
	if got, err := port.ListRoleDirectory(ctx, r); err != nil || got.OrganizationVersion != 6 || len(got.Roles) != 2 {
		t.Fatal("genuine current manager restart", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := port.ListRoleDirectory(ctx, r); err == nil || len(got.Roles) != 0 {
		t.Fatal("canceled graph read returned role data", err)
	}
}

// The selected RoleList route serves the same native directory over the real
// HTTPS graph: static roles first, then the exact custom roles, with the native
// caller-bound continuation. A plain member is denied without any page.
func proveReferenceOrganizationRoleDirectoryHTTP(t *testing.T, ctx context.Context, client *http.Client, base string, owner, member organizationTestHuman, org, other organization.ID, ids []organization.ID) {
	t.Helper()
	list := func(h organizationTestHuman, query url.Values) (int, organizationhttp.RoleDirectoryResponse) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/organization/role/list?"+query.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+h.auth.Bearer.Token())
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 65537))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 65536 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(wire, []byte(h.auth.Bearer.Token())) {
			t.Fatal("role directory response custody")
		}
		var out organizationhttp.RoleDirectoryResponse
		if response.StatusCode == http.StatusOK && json.Unmarshal(wire, &out) != nil {
			t.Fatal("role directory response decoding")
		}
		return response.StatusCode, out
	}
	sorted := append([]organization.ID(nil), ids...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	query := url.Values{"organizationID": {string(org)}, "limit": {"4"}}
	code, page := list(owner, query)
	if code != http.StatusOK || page.OrganizationVersion != 5 || page.PolicyID == "" || page.PolicyVersion != 9 || len(page.Roles) != 4 || page.NextCursor == "" {
		t.Fatal("genuine HTTP role directory page", code)
	}
	for index, want := range []organization.Role{organization.RoleAdministrator, organization.RoleMember, organization.RoleOwner} {
		entry := page.Roles[index]
		if entry.Kind != "static" || entry.Static == nil || entry.Dynamic != nil || entry.Static.Role != want || entry.Static.PolicyVersion != page.PolicyVersion {
			t.Fatal("genuine HTTP static role entry", index)
		}
	}
	if entry := page.Roles[3]; entry.Kind != "dynamic" || entry.Dynamic == nil || entry.Dynamic.ID != sorted[0] || len(entry.Dynamic.Statements) != 3 || entry.Dynamic.Statements[2].Effect != "deny" {
		t.Fatal("genuine HTTP custom role entry")
	}
	query.Set("cursor", page.NextCursor)
	code, next := list(owner, query)
	if code != http.StatusOK || len(next.Roles) != 1 || next.NextCursor != "" || next.Roles[0].Dynamic == nil || next.Roles[0].Dynamic.ID != sorted[1] {
		t.Fatal("genuine HTTP role directory continuation", code)
	}
	if code, denied := list(member, url.Values{"organizationID": {string(org)}, "limit": {"4"}}); code != http.StatusForbidden || len(denied.Roles) != 0 {
		t.Fatal("genuine plain member listed roles over HTTP", code)
	}
	if code, _ := list(member, query); code == http.StatusOK {
		t.Fatal("owner continuation admitted another caller")
	}
	// The same owner manages both organizations; A's cursor is bound to A.
	replay := url.Values{"organizationID": {string(other)}, "limit": {"4"}, "cursor": {page.NextCursor}}
	if code, replayed := list(owner, replay); code != http.StatusBadRequest || len(replayed.Roles) != 0 {
		t.Fatal("organization A cursor admitted on organization B", code)
	}
	if code, denied := list(member, url.Values{"organizationID": {string(other)}, "limit": {"4"}}); code != http.StatusForbidden || len(denied.Roles) != 0 {
		t.Fatal("genuine non-member listed roles over HTTP", code)
	}
}
