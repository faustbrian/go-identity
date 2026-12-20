//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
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
