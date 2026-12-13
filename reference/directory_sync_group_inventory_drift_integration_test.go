//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type referenceDirectoryGroupInventoryPolicy struct{ referenceDirectoryPolicy }

func (p referenceDirectoryGroupInventoryPolicy) ObserveDirectoryGroupAuthorization(ctx context.Context, d authorization.DecisionContext, version uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	if d.Request.Action != "identity.sso.directory-sync-inspect-group-inventory-drift" {
		return p.referenceDirectoryPolicy.ObserveDirectoryGroupAuthorization(ctx, d, version)
	}
	if ctx.Err() != nil || d.Validate() != nil {
		return ssopg.ProviderUpdateAuthorizationEvidence{}, authorization.ErrDecisionUnavailable
	}
	outcome := authorization.Deny
	if d.PolicyRevision == 9 && d.Request.Tenant == otpTenant && d.Request.Subject.Kind == authorization.SubjectServiceAccount &&
		d.Request.Subject.ID == referenceDirectorySCIMActor && d.Request.Resource.Type == "sso.directory-generation" {
		outcome = authorization.Allow
	}
	return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision},
		ActorAuthorizationVersion: version, ValidUntil: d.Request.Environment.Time.Add(15 * time.Second)}, nil
}

func prepareReferenceGroupInventoryDriftWitness(t *testing.T, ctx context.Context, f liveStores, source referenceDirectorySCIMSource,
	member referenceDirectorySCIMEdge, team organization.ID, mapping scimorganization.DirectoryMappingConfig,
	generation referenceDirectoryProjection, worker *reference.DirectoryGroupApplyService, bind referenceDirectoryApplyBinding,
	status func() referenceDirectoryProjection) func([32]byte, scimorganization.DirectoryMembershipDriftKind) {
	t.Helper()
	user, err := source.native.Execute(ctx, scim.Request{Operation: scim.UserGet, Credential: source.bearer, ResourceID: member.userID})
	if err != nil || referenceDirectorySCIMResourceID(t, user, http.StatusOK) != member.userID {
		t.Fatal("read the real Group member before selecting explicit source activity", err)
	}
	active, err := source.native.Execute(ctx, scim.Request{
		Operation: scim.UserPatch, Credential: source.bearer, ResourceID: member.userID, IfMatch: user.ETag,
		ContentType: "application/scim+json",
		Body:        []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`),
	})
	if err != nil || referenceDirectorySCIMResourceID(t, active, http.StatusOK) != member.userID {
		t.Fatal("select explicit activity through the actual source User owner", err)
	}
	nestedBody, err := json.Marshal(map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "displayName": "Unmapped nested reference",
		"members": []map[string]string{{"type": "Group", "value": member.groupID}},
	})
	if err != nil {
		t.Fatal("encode the unrelated nested Group reference", err)
	}
	nested, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupCreate, Credential: source.bearer,
		ContentType: "application/scim+json", IdempotencyKey: "reference-directory-inventory-nested-group", Body: nestedBody})
	if err != nil {
		t.Fatal("create the unrelated real nested Group without flattening its member", err)
	}
	nestedID := referenceDirectorySCIMResourceID(t, nested, http.StatusCreated)
	inventoryWorker := bind(ctx, reference.DirectoryGroupApplyConfiguration{
		Mapping: mapping, Authorization: referenceDirectoryPolicy{}, ApplyAuthorization: referenceDirectoryGroupInventoryPolicy{},
	})
	owner, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal("construct the actual source-grant reader", err)
	}
	grantScope := organizationpg.DirectoryTeamGrantScope{
		TenantID: member.scope.TenantID, OrganizationID: member.scope.OrganizationID,
		ProviderID: organization.ID(member.scope.ProviderID), ConnectionID: organization.ID(member.scope.ConnectionID),
		GroupID: organization.ID(member.groupID), TeamID: team, UserID: identity.UserID(member.userID),
	}
	type previewState struct {
		generation referenceDirectoryProjection
		grant      organizationpg.DirectoryTeamMembershipObservation
		counts     [5]int
	}
	observeState := func() previewState {
		t.Helper()
		state := previewState{generation: status()}
		state.grant, err = owner.ObserveDirectoryTeamMembership(ctx, grantScope)
		if err != nil {
			t.Fatal("observe the exact persisted Group attribution", err)
		}
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization.directory_team_grants),
 (SELECT count(*) FROM audit.records),
 (SELECT count(*) FROM outbox_messages),
 (SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM identity.identity_command_id_claims)`).Scan(&state.counts[0], &state.counts[1], &state.counts[2], &state.counts[3], &state.counts[4]); err != nil {
			t.Fatal("observe protected effects around Group inventory inspection", err)
		}
		return state
	}
	return func(checkpoint [32]byte, wantKind scimorganization.DirectoryMembershipDriftKind) {
		t.Helper()
		request := ssopg.DirectoryGroupInventoryDriftRequest{
			GenerationID: generation.GenerationID, ProviderID: sso.ProviderID(generation.ProviderID), MappingVersion: generation.MappingVersion,
			PredecessorCheckpoint: checkpoint, GroupBudget: scim.SnapshotBudget{Resources: 3, Bytes: source.config.Limits.SnapshotBytes},
			UserBudget: scim.SnapshotBudget{Resources: 1, Bytes: source.config.Limits.SnapshotBytes}, MaximumEdges: 1,
		}
		before := observeState()
		if report, err := worker.ObserveInventoryDrift(ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(report, ssopg.DirectoryGroupInventoryDrift{}) {
			t.Fatal("target-known Group permission disclosed the connection inventory", err)
		}
		original, err := source.groups.ObserveDirectorySource(ctx, member.scope)
		if err != nil {
			t.Fatal("observe the genuine source for exact native forwarding assertions", err)
		}
		groups, err := source.groups.ReadDirectoryGroupInventory(ctx, original, request.GroupBudget)
		if err != nil || !groups.Complete || len(groups.Groups) != 3 {
			t.Fatal("native inventory did not retain the direct, empty and nested Groups", err)
		}
		users, err := source.groups.ReadDirectoryUserInventory(ctx, original, request.UserBudget)
		if err != nil || !users.Complete || len(users.Users) != 1 {
			t.Fatal("native inventory did not retain the actual local User link", err)
		}
		linked := users.Users[0]
		if linked.ResourceID != member.userID || linked.UserID != grantScope.UserID || linked.State != scimpostgres.DirectoryMembershipUserActive || linked.Revision != active.ETag {
			t.Fatal("native User inventory lost explicit activity or the persisted local identity")
		}
		var direct scimpostgres.DirectoryGroupInventoryEntry
		nestedPresent := false
		for _, group := range groups.Groups {
			if group.ResourceID == member.groupID {
				direct = group
			}
			if group.ResourceID == nestedID {
				nestedPresent = !group.Deleted && reflect.DeepEqual(group.Members, []scimpostgres.DirectoryGroupMemberReference{{Type: "Group", ResourceID: member.groupID}})
			}
		}
		if direct.ResourceID == "" || direct.Deleted || direct.Revision != member.groupETag || !nestedPresent {
			t.Fatal("native inventory lost the exact live direct edge or the unrelated nested Group")
		}
		want := ssopg.DirectoryGroupInventoryDrift{Complete: true, Memberships: []ssopg.DirectoryGroupInventoryDriftEntry{{
			GroupID: direct.ResourceID, GroupRevision: direct.Revision, GroupGeneration: direct.Generation, GroupCommandID: direct.CommandID,
			MemberResourceID: member.userID, User: linked, TeamID: team, Disposition: ssopg.DirectoryGroupInventoryMapped,
			Drift: scimorganization.DirectoryMembershipDrift{Kind: wantKind},
		}}}
		report, err := inventoryWorker.ObserveInventoryDrift(ctx, request)
		if err != nil || !reflect.DeepEqual(report, want) {
			t.Fatal("Reference did not discover the one positive direct User edge with exact native metadata and drift", err)
		}
		if f.directoryGroupPreview != nil && wantKind == scimorganization.DirectoryMembershipDriftMissingSourceGrant {
			proveReferenceDirectoryGroupInventoryPage(t, ctx, f, source, mapping, generation, checkpoint, want.Memberships, inventoryWorker, f.directoryGroupPreview, status)
		}
		if after := observeState(); after != before {
			t.Fatal("Group inventory inspection changed Status, its exact attribution, or protected effects")
		}
		finalGroups, groupErr := source.groups.ReadDirectoryGroupInventory(ctx, original, request.GroupBudget)
		finalUsers, userErr := source.groups.ReadDirectoryUserInventory(ctx, original, request.UserBudget)
		if groupErr != nil || userErr != nil || !reflect.DeepEqual(finalGroups, groups) || !reflect.DeepEqual(finalUsers, users) {
			t.Fatal("Group inventory inspection changed the retained native source", groupErr, userErr)
		}
	}
}
