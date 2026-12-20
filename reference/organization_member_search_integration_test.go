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

func TestReferencePostgresOrganizationMemberSearch(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationMemberSearch: true, postgresBaseline: true})
}

func proveReferenceOrganizationMemberSearch(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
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
	key := func(text string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key("reference-member-search-create"), Name: "Member search", Slug: "member-search", CorrelationID: "member-search"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create through genuine Reference owner", err)
	}
	request := organization.ReadRequest{Authentication: member.auth, OrganizationID: created.OrganizationID, Search: string(owner.user), Limit: 1, CorrelationID: "member-search"}
	if page, err := port.ListMembers(ctx, request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
		t.Fatal("genuine nonmember obtained a search projection")
	}
	added, err := port.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: owner.auth, IdempotencyKey: key("reference-member-search-add"), OrganizationID: created.OrganizationID, OrganizationVersion: 1, UserID: member.user, Role: organization.RoleMember, CorrelationID: "member-search"}, "127.0.0.1")
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("admit genuine member through original native authority", err)
	}
	ids := []identity.UserID{owner.user, member.user}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	// Select the later actual ID: ignoring the predicate before LIMIT1 returns
	// the earlier unrelated member, regardless of randomly assigned identity IDs.
	request.Search = string(ids[1])
	page, err := port.ListMembers(ctx, request)
	if err != nil || len(page.Members) != 1 || page.Members[0].UserID != ids[1] || page.NextCursor != "" {
		t.Fatal("genuine current member search did not precede the native limit", err)
	}
	request.Limit = 200
	if page, err := port.ListMembers(ctx, request); err != nil || len(page.Members) != 1 || page.Members[0].UserID != ids[1] {
		t.Fatal("Reference lost the selected catalog maximum", err)
	}
	foreign := request
	foreign.Authentication.TenantID = "unconfigured-tenant"
	if page, err := port.ListMembers(ctx, foreign); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
		t.Fatal("member search crossed the genuine session tenant")
	}
	request.Search, request.Limit = "", 100
	if page, err := port.ListMembers(ctx, request); err != nil || len(page.Members) != 2 || page.Members[0].UserID != ids[0] || page.Members[1].UserID != ids[1] {
		t.Fatal("empty-search legacy Reference list changed", err)
	}
	removed, err := port.RemoveMember(ctx, organization.RemoveMemberOperationRequest{Authentication: owner.auth, OrganizationID: created.OrganizationID, OrganizationVersion: 2, UserID: member.user, MemberVersion: 1, CorrelationID: "member-search-remove"}, "127.0.0.1")
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("remove actual search reader", err)
	}
	request.Search = string(owner.user)
	if page, err := port.ListMembers(ctx, request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
		t.Fatal("removed member retained search authority")
	}
}
