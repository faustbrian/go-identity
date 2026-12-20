//go:build integration

package reference_test

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationScopedMyTeamDirectory(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationTeams: true, organizationMyTeamDirectory: true, postgresBaseline: true})
}

func proveReferenceOrganizationMyTeamDirectory(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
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
	key := func(label string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(label))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key("my-directory-org"), Name: "Own-team directory", Slug: "own-team-directory", CorrelationID: "my-directory"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine own-team organization creation", err)
	}
	org := created.OrganizationID
	ids := make([]organization.ID, 2)
	for index := range ids {
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		ids[index] = organization.ID(id)
		result, err := port.CreateTeam(ctx, organization.CreateTeamOperationRequest{Authentication: owner.auth, IdempotencyKey: key(fmt.Sprintf("my-directory-team-%d", index)), OrganizationID: org, OrganizationVersion: uint64(1 + index), TeamID: ids[index], Name: fmt.Sprintf("Own team %d", index), CorrelationID: "my-directory"}, "127.0.0.1")
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine own-team creation", err)
		}
	}
	request := organization.MyTeamDirectoryRequest{Authentication: member.auth, OrganizationID: org, Limit: 1, CorrelationID: "my-directory"}
	if page, err := port.ListMyTeamDirectory(ctx, request); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
		t.Fatal("genuine nonmember obtained own-team metadata", err)
	}
	added, err := port.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: owner.auth, IdempotencyKey: key("my-directory-member"), OrganizationID: org, OrganizationVersion: 3, UserID: member.user, Role: organization.RoleMember, CorrelationID: "my-directory"}, "127.0.0.1")
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine ordinary membership admission", err)
	}
	for index, team := range ids {
		result, err := port.AddTeamMember(ctx, organization.AddTeamMemberOperationRequest{Authentication: owner.auth, IdempotencyKey: key(fmt.Sprintf("my-directory-bind-%d", index)), OrganizationID: org, OrganizationVersion: uint64(4 + index), TeamID: team, TeamVersion: 1, UserID: member.user, OrganizationMemberVersion: 1, CorrelationID: "my-directory"}, "127.0.0.1")
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine own-team binding", err)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	first, err := port.ListMyTeamDirectory(ctx, request)
	if err != nil || len(first.Teams) != 1 || first.Teams[0].ID != ids[0] || first.NextCursor == "" || string(first.NextCursor) == string(ids[0]) {
		t.Fatal("genuine own-team list did not return scoped continuation", err)
	}
	request.Cursor = first.NextCursor
	if second, err := port.ListMyTeamDirectory(ctx, request); err != nil || len(second.Teams) != 1 || second.Teams[0].ID != ids[1] || second.NextCursor != "" {
		t.Fatal("genuine own-team continuation lost custody/EOF", err)
	}
	for _, variant := range []string{"owner", "tenant", "organization"} {
		changed := request
		switch variant {
		case "owner":
			changed.Authentication = owner.auth
		case "tenant":
			changed.Authentication.TenantID = "unconfigured-tenant"
		case "organization":
			changed.OrganizationID = ids[0]
		}
		if page, err := port.ListMyTeamDirectory(ctx, changed); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
			t.Fatal("genuine own-team locator crossed scope", variant, err)
		}
	}
	selected := request
	selected.Cursor, selected.Limit = "", 200
	if page, err := port.ListMyTeamDirectory(ctx, selected); err != nil || len(page.Teams) != 2 || page.NextCursor != "" {
		t.Fatal("genuine own-team reader lost selected200 admission", err)
	}
	manager := request
	manager.Authentication, manager.Cursor, manager.Limit = owner.auth, "", 200
	if page, err := port.ListMyTeamDirectory(ctx, manager); err != nil || len(page.Teams) != 0 || page.NextCursor != "" {
		t.Fatal("manager authority incorrectly exposed global MyTeams", err)
	}
	raw := organization.TeamReadRequest{Authentication: member.auth, OrganizationID: org, Limit: 1, CorrelationID: "my-directory-raw"}
	legacy, err := port.ListMyTeams(ctx, raw)
	if err != nil || legacy.NextTeamCursor != string(ids[0]) {
		t.Fatal("Reference changed literal legacy own-team result", err)
	}
	raw.Cursor = legacy.NextTeamCursor
	if next, err := port.ListMyTeams(ctx, raw); err != nil || len(next.Teams) != 1 || next.Teams[0].ID != ids[1] || next.NextTeamCursor != "" {
		t.Fatal("Reference changed legacy own-team continuation", err)
	}
	removedTeam, err := port.RemoveTeamMember(ctx, organization.RemoveTeamMemberOperationRequest{Authentication: owner.auth, OrganizationID: org, OrganizationVersion: 6, TeamID: ids[0], TeamVersion: 2, UserID: member.user, OrganizationMemberVersion: 1, MembershipVersion: 1, CorrelationID: "my-directory-team-remove"}, "127.0.0.1")
	if err != nil || removedTeam.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine own-team departure", err)
	}
	if page, err := port.ListMyTeamDirectory(ctx, request); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
		t.Fatal("still-active member resumed changed team visibility generation", err)
	}
	if page, err := port.ListMyTeamDirectory(ctx, selected); err != nil || len(page.Teams) != 1 || page.Teams[0].ID != ids[1] || page.NextCursor != "" {
		t.Fatal("current own-team visibility did not reflect actual departure", err)
	}
	removed, err := port.RemoveMember(ctx, organization.RemoveMemberOperationRequest{Authentication: owner.auth, OrganizationID: org, OrganizationVersion: 7, UserID: member.user, MemberVersion: 1, CorrelationID: "my-directory-remove"}, "127.0.0.1")
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine current member removal", err)
	}
	for _, old := range []organization.MyTeamDirectoryRequest{request, selected} {
		if page, err := port.ListMyTeamDirectory(ctx, old); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
			t.Fatal("removed member retained own-team metadata", err)
		}
	}
}
