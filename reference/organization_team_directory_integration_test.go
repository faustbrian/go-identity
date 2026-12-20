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

func TestReferencePostgresOrganizationScopedTeamDirectory(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationTeams: true, organizationTeamDirectory: true, postgresBaseline: true})
}

func proveReferenceOrganizationTeamDirectory(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	manager := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages)
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	key := func(label string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(label))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key("directory-org"), Name: "Scoped directory", Slug: "scoped-directory", CorrelationID: "directory"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine directory organization creation", err)
	}
	org := created.OrganizationID
	ids := make([]organization.ID, 2)
	for index := range ids {
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		ids[index] = organization.ID(id)
		result, err := port.CreateTeam(ctx, organization.CreateTeamOperationRequest{Authentication: owner.auth, IdempotencyKey: key("directory-team-" + string(rune('a'+index))), OrganizationID: org, OrganizationVersion: uint64(1 + index), TeamID: ids[index], Name: "Directory team", CorrelationID: "directory"}, "127.0.0.1")
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine directory team creation", err)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	request := organization.TeamDirectoryRequest{Authentication: owner.auth, OrganizationID: org, Limit: 1, CorrelationID: "directory"}
	denied := request
	denied.Authentication = manager.auth
	if page, err := port.ListTeamDirectory(ctx, denied); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
		t.Fatal("genuine nonmember obtained current team metadata", err)
	}
	added, err := port.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: owner.auth, IdempotencyKey: key("directory-manager"), OrganizationID: org, OrganizationVersion: 3, UserID: manager.user, Role: organization.RoleAdministrator, CorrelationID: "directory"}, "127.0.0.1")
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine current administrator admission", err)
	}
	first, err := port.ListTeamDirectory(ctx, request)
	if err != nil || len(first.Teams) != 1 || first.Teams[0].ID != ids[0] || first.NextCursor == "" || string(first.NextCursor) == string(ids[0]) {
		t.Fatal("genuine team.list did not return scoped continuation", err)
	}
	request.Cursor = first.NextCursor
	if second, err := port.ListTeamDirectory(ctx, request); err != nil || len(second.Teams) != 1 || second.Teams[0].ID != ids[1] || second.NextCursor != "" {
		t.Fatal("genuine scoped team directory continuation lost custody/EOF", err)
	}
	for _, variant := range []string{"other-manager", "tenant", "organization"} {
		changed := request
		switch variant {
		case "other-manager":
			changed.Authentication = manager.auth
		case "tenant":
			changed.Authentication.TenantID = "unconfigured-tenant"
		case "organization":
			changed.OrganizationID = ids[0]
		}
		if page, err := port.ListTeamDirectory(ctx, changed); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
			t.Fatal("genuine directory locator crossed current scope", variant, err)
		}
	}
	admin := request
	admin.Authentication, admin.Cursor, admin.Limit = manager.auth, "", 200
	if page, err := port.ListTeamDirectory(ctx, admin); err != nil || len(page.Teams) != 2 || page.NextCursor != "" {
		t.Fatal("genuine administrator lost selected200 admission", err)
	}
	admin.Limit = 1
	adminFirst, err := port.ListTeamDirectory(ctx, admin)
	if err != nil || adminFirst.NextCursor == "" {
		t.Fatal(err)
	}
	admin.Cursor = adminFirst.NextCursor
	raw := organization.TeamReadRequest{Authentication: owner.auth, OrganizationID: org, Limit: 1, CorrelationID: "directory-raw"}
	legacy, err := port.ListTeams(ctx, raw)
	if err != nil || legacy.NextTeamCursor != string(ids[0]) {
		t.Fatal("Reference changed legacy raw TeamID result", err)
	}
	raw.Cursor = legacy.NextTeamCursor
	if next, err := port.ListTeams(ctx, raw); err != nil || len(next.Teams) != 1 || next.Teams[0].ID != ids[1] || next.NextTeamCursor != "" {
		t.Fatal("Reference changed legacy raw continuation", err)
	}
	removed, err := port.RemoveMember(ctx, organization.RemoveMemberOperationRequest{Authentication: owner.auth, OrganizationID: org, OrganizationVersion: 4, UserID: manager.user, MemberVersion: 1, CorrelationID: "directory-remove"}, "127.0.0.1")
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine administrator removal", err)
	}
	for _, old := range []organization.TeamDirectoryRequest{admin, request} {
		if page, err := port.ListTeamDirectory(ctx, old); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
			t.Fatal("removed manager/stale owner generation retained directory continuation", err)
		}
	}
}
