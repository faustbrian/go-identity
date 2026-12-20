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

func TestReferencePostgresOrganizationScopedTeamRoster(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationTeams: true, organizationTeamRoster: true, postgresBaseline: true})
}

func proveReferenceOrganizationTeamRoster(t *testing.T, ctx context.Context, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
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
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key("roster-org"), Name: "Scoped roster", Slug: "scoped-roster", CorrelationID: "scoped-roster"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine roster organization", err)
	}
	org := created.OrganizationID
	newID := func() organization.ID {
		t.Helper()
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		return organization.ID(id)
	}
	team, other := newID(), newID()
	if result, err := port.CreateTeam(ctx, organization.CreateTeamOperationRequest{Authentication: owner.auth, IdempotencyKey: key("roster-team"), OrganizationID: org, OrganizationVersion: 1, TeamID: team, Name: "Roster team", CorrelationID: "scoped-roster"}, "127.0.0.1"); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine roster team creation", err)
	}
	// This actual signed-in recipient is still a nonmember. Reuse this human
	// before admission instead of consuming another unrelated signup rate slot.
	if page, err := port.ListTeamRoster(ctx, organization.TeamRosterRequest{Authentication: member.auth, OrganizationID: org, TeamID: team, Limit: 1, CorrelationID: "roster-nonmember"}); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
		t.Fatal("genuine nonmember obtained an existing team's roster")
	}
	if result, err := port.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: owner.auth, IdempotencyKey: key("roster-member"), OrganizationID: org, OrganizationVersion: 2, UserID: member.user, Role: organization.RoleMember, CorrelationID: "scoped-roster"}, "127.0.0.1"); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine roster organization membership", err)
	}
	for index, human := range []organizationTestHuman{member, owner} {
		label := "roster-team-member"
		if index == 1 {
			label = "roster-team-owner"
		}
		result, err := port.AddTeamMember(ctx, organization.AddTeamMemberOperationRequest{Authentication: owner.auth, IdempotencyKey: key(label), OrganizationID: org, OrganizationVersion: uint64(3 + index), TeamID: team, TeamVersion: uint64(1 + index), UserID: human.user, OrganizationMemberVersion: 1, CorrelationID: "scoped-roster"}, "127.0.0.1")
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine roster team admission", err)
		}
	}
	if result, err := port.CreateTeam(ctx, organization.CreateTeamOperationRequest{Authentication: owner.auth, IdempotencyKey: key("roster-other-team"), OrganizationID: org, OrganizationVersion: 5, TeamID: other, Name: "Other team", CorrelationID: "scoped-roster"}, "127.0.0.1"); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine distinct team scope", err)
	}
	ids := []identity.UserID{owner.user, member.user}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	request := organization.TeamRosterRequest{Authentication: member.auth, OrganizationID: org, TeamID: team, Limit: 1, CorrelationID: "scoped-roster"}
	first, err := port.ListTeamRoster(ctx, request)
	if err != nil || len(first.Members) != 1 || first.Members[0].UserID != ids[0] || first.NextCursor == "" || string(first.NextCursor) == string(ids[0]) {
		t.Fatal("genuine own-team reader did not receive a scoped continuation", err)
	}
	request.Cursor = first.NextCursor
	if second, err := port.ListTeamRoster(ctx, request); err != nil || len(second.Members) != 1 || second.Members[0].UserID != ids[1] || second.NextCursor != "" {
		t.Fatal("genuine scoped team roster continuation", err)
	}
	for _, variant := range []string{"other-team", "other-actor", "tenant"} {
		changed := request
		switch variant {
		case "other-team":
			changed.TeamID = other
		case "other-actor":
			changed.Authentication = owner.auth
		case "tenant":
			changed.Authentication.TenantID = "unconfigured-tenant"
		}
		if page, err := port.ListTeamRoster(ctx, changed); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
			t.Fatal("Reference scoped roster crossed genuine authority", variant)
		}
	}
	manager := request
	manager.Authentication, manager.Cursor, manager.Limit = owner.auth, "", 200
	if page, err := port.ListTeamRoster(ctx, manager); err != nil || len(page.Members) != 2 || page.NextCursor != "" {
		t.Fatal("Reference lost selected200 bound or original manager policy", err)
	}
	manager.Limit = 1
	ownerPage, err := port.ListTeamRoster(ctx, manager)
	if err != nil || ownerPage.NextCursor == "" {
		t.Fatal(err)
	}
	raw := organization.TeamReadRequest{Authentication: member.auth, OrganizationID: org, TeamID: team, Limit: 1, CorrelationID: "legacy-roster"}
	legacy, err := port.ListTeamMembers(ctx, raw)
	if err != nil || legacy.NextTeamCursor != string(ids[0]) {
		t.Fatal("Reference legacy raw team reader changed", err)
	}
	raw.Cursor = legacy.NextTeamCursor
	if page, err := port.ListTeamMembers(ctx, raw); err != nil || len(page.TeamMembers) != 1 || page.TeamMembers[0].UserID != ids[1] || page.NextTeamCursor != "" {
		t.Fatal("Reference legacy raw continuation changed", err)
	}
	removed, err := port.RemoveTeamMember(ctx, organization.RemoveTeamMemberOperationRequest{Authentication: owner.auth, OrganizationID: org, OrganizationVersion: 6, TeamID: team, TeamVersion: 3, UserID: member.user, OrganizationMemberVersion: 1, MembershipVersion: 1, CorrelationID: "scoped-roster-remove"}, "127.0.0.1")
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine roster reader withdrawal", err)
	}
	if page, err := port.ListTeamRoster(ctx, request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
		t.Fatal("withdrawn team member kept a Reference continuation")
	}
	manager.Cursor = ownerPage.NextCursor
	if page, err := port.ListTeamRoster(ctx, manager); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
		t.Fatal("manager continued after genuine team authority changed")
	}
}
