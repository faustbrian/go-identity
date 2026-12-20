//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"sort"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationScopedMemberDirectory(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationMemberDirectory: true, postgresBaseline: true})
}

func proveReferenceOrganizationMemberDirectory(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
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
	key, err := identity.NewIdempotencyKey([]byte("member-directory-org"))
	if err != nil {
		t.Fatal(err)
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key, Name: "Member directory", Slug: "member-directory", CorrelationID: "member-directory"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine directory organization creation", err)
	}
	org := created.OrganizationID
	request := organization.MemberDirectoryRequest{Authentication: member.auth, OrganizationID: org, Limit: 1, CorrelationID: "member-directory"}
	if page, err := port.ListMemberDirectory(ctx, request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
		t.Fatal("genuine nonmember obtained current member directory", err)
	}
	key, err = identity.NewIdempotencyKey([]byte("member-directory-member"))
	if err != nil {
		t.Fatal(err)
	}
	added, err := port.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: owner.auth, IdempotencyKey: key, OrganizationID: org, OrganizationVersion: 1, UserID: member.user, Role: organization.RoleMember, CorrelationID: "member-directory"}, "127.0.0.1")
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine ordinary membership admission", err)
	}
	ids := []identity.UserID{owner.user, member.user}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	first, err := port.ListMemberDirectory(ctx, request)
	if err != nil || len(first.Members) != 1 || first.Members[0].UserID != ids[0] || first.NextCursor == "" || string(first.NextCursor) == string(ids[0]) {
		t.Fatal("genuine current member did not receive scoped continuation", err)
	}
	request.Cursor = first.NextCursor
	if second, err := port.ListMemberDirectory(ctx, request); err != nil || len(second.Members) != 1 || second.Members[0].UserID != ids[1] || second.NextCursor != "" {
		t.Fatal("genuine member continuation lost exact custody/EOF", err)
	}
	for _, variant := range []string{"owner", "tenant", "organization"} {
		changed := request
		switch variant {
		case "owner":
			changed.Authentication = owner.auth
		case "tenant":
			changed.Authentication.TenantID = "unconfigured-tenant"
		case "organization":
			changed.OrganizationID = organization.ID(member.user)
		}
		if page, err := port.ListMemberDirectory(ctx, changed); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
			t.Fatal("genuine member locator crossed scope", variant, err)
		}
	}
	selected := request
	selected.Cursor, selected.Limit = "", 200
	if page, err := port.ListMemberDirectory(ctx, selected); err != nil || len(page.Members) != 2 || page.NextCursor != "" {
		t.Fatal("genuine ordinary member lost unfiltered selected200 admission", err)
	}
	manager := request
	manager.Authentication, manager.Cursor = owner.auth, ""
	ownerFirst, err := port.ListMemberDirectory(ctx, manager)
	if err != nil || ownerFirst.NextCursor == "" {
		t.Fatal("genuine owner member policy did not admit scoped continuation", err)
	}
	manager.Cursor = ownerFirst.NextCursor
	raw := organization.ReadRequest{Authentication: member.auth, OrganizationID: org, Limit: 1, CorrelationID: "member-directory-raw"}
	legacy, err := port.ListMembers(ctx, raw)
	if err != nil || legacy.NextCursor != ids[0] {
		t.Fatal("Reference changed legacy raw member result", err)
	}
	raw.Cursor = legacy.NextCursor
	if next, err := port.ListMembers(ctx, raw); err != nil || len(next.Members) != 1 || next.Members[0].UserID != ids[1] || next.NextCursor != "" {
		t.Fatal("Reference changed legacy raw member continuation", err)
	}
	raw.Cursor, raw.Limit = "", 200
	if _, err := port.ListMembers(ctx, raw); err == nil {
		t.Fatal("Reference widened legacy empty raw100")
	}
	raw.Search = string(member.user)
	if searched, err := port.ListMembers(ctx, raw); err != nil || len(searched.Members) != 1 || searched.Members[0].UserID != member.user {
		t.Fatal("Reference changed existing scoped searched200", err)
	}
	removed, err := port.RemoveMember(ctx, organization.RemoveMemberOperationRequest{Authentication: owner.auth, OrganizationID: org, OrganizationVersion: 2, UserID: member.user, MemberVersion: 1, CorrelationID: "member-directory-remove"}, "127.0.0.1")
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine member removal", err)
	}
	for _, old := range []organization.MemberDirectoryRequest{request, manager} {
		if page, err := port.ListMemberDirectory(ctx, old); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
			t.Fatal("removed member/still-active stale owner retained member continuation", err)
		}
	}
	manager.Cursor, manager.Limit = "", 200
	if page, err := port.ListMemberDirectory(ctx, manager); err != nil || len(page.Members) != 1 || page.Members[0].UserID != owner.user || page.NextCursor != "" {
		t.Fatal("current owner could not restart current unfiltered page", err)
	}
}
