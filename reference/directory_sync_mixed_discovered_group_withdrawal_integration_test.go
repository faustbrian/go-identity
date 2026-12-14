//go:build integration

package reference_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresDirectoryMixedDiscoveredGroupWithdrawal(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryGroupApply: true, directoryDiscoveredGroupWithdrawal: true,
	})
}

// Continue only after the existing genuine member-inventory journey has proved
// the active User, real GroupReplace absence and unchanged independent local grant.
func proveReferenceDiscoveredGroupWithdrawal(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig,
	source referenceDirectorySCIMSource, mapping scimorganization.DirectoryMappingConfig,
	generation ssopg.DirectorySyncGeneration, predecessor [32]byte, retained organizationpg.DirectoryTeamMemberInventoryEntry,
	organizations *organizationpg.Repository, admin *ssopg.DirectorySyncService, human organizationTestHuman) {
	t.Helper()
	if len(mapping.Groups) != 1 || len(mapping.Members) != 1 || !retained.Parent.Active || retained.Parent.RetainedGrantVersion != 0 ||
		retained.Source.Scope != retained.Parent.Scope || retained.Source.MemberResourceID != organization.ID(mapping.Members[0].MemberID) ||
		retained.Parent.Scope.UserID != mapping.Members[0].UserID {
		t.Fatal("withdrawal requires the original ordinary parent and its exact active source User mapping")
	}
	apply := reference.DirectoryMixedApplyConfiguration{
		Users: scimorganization.DirectoryUserMappingConfig{TenantID: mapping.TenantID, OrganizationID: mapping.OrganizationID,
			ProviderID: mapping.ProviderID, ConnectionID: mapping.ConnectionID, MappingVersion: mapping.MappingVersion,
			Members: mapping.Members, AllowWithdrawal: true},
		Groups: &mapping, Authorization: referenceDirectoryPolicy{},
		ApplyAuthorization: referenceRetainedMemberInventoryPolicy{generation: generation.ID},
		MaximumMembers:     100, MaximumPerUser: 10, RetainPendingInput: true,
	}
	compose := func(retain bool) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		selected, directory := c, *c.DirectorySync
		configuration := apply
		configuration.RetainPendingInput = retain
		directory.ConnectionID, directory.RequireSCIMSourceForStart, directory.ManagedSCIMStartSource = mapping.ConnectionID, false, nil
		directory.GroupSource = &reference.DirectoryGroupSourceConfiguration{SCIM: source.config, MaximumMembers: scim.DefaultGroupMembers,
			Mixed: &reference.DirectoryMixedConfiguration{Apply: &configuration, RetainPendingInputHistory: true}}
		selected.DirectorySync, selected.HTTPDirectorySync = &directory, nil
		stores, err := reference.ComposeStoresWithDirectoryMemberInventory(selected, deps, reference.DirectoryMemberInventoryValidate)
		if err != nil {
			t.Fatal("compose the retained role-free member graph on the original primary", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := stores.Close(cleanup); err != nil {
				t.Error(err)
			}
		})
		providers, err := reference.ComposeProviders(stores)
		if err != nil {
			t.Fatal(err)
		}
		workers, err := reference.ComposeWorkers(stores, providers, configs...)
		if err != nil {
			t.Fatal(err)
		}
		features, err := reference.ComposeFeatures(stores, providers, workers)
		if err != nil {
			t.Fatal(err)
		}
		return stores, features
	}
	stores, features := compose(true)
	modules := []reference.ModuleID{"identity/postgres", "organization/postgres", "sso/postgres"}
	installation := applyRequest(t, ctx, stores, modules)
	if len(installation.Plan.Steps) != 3 {
		t.Fatal("mixed selection must add only existing membership, successor and retained custody histories")
	}
	for _, step := range installation.Plan.Steps {
		switch step.ID {
		case "1_organization_directory_membership_grants", "1_organization_directory_membership_successor", "2_sso_directory_sync_mixed_custody":
		default:
			t.Fatal("ordinary Group withdrawal selected an unrelated schema change", step.ID)
		}
	}
	installation.CommandID = commandIDForReference(t)
	installation.IdempotencyKey = enterpriseKey(t, "directory-group-withdrawal-mixed-history")
	if result, err := stores.ReferenceMigrationApply(ctx, installation); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("install existing native mixed histories through their saved Reference plan", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize the explicitly retained member-source graph", err)
	}
	worker, err := features.DirectoryMixedApply()
	if err != nil {
		t.Fatal(err)
	}
	_, unselectedFeatures := compose(false)
	if err := unselectedFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	unselected, err := unselectedFeatures.DirectoryMixedApply()
	if err != nil {
		t.Fatal(err)
	}
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	assertLocalMember := func() {
		t.Helper()
		page, err := port.ListTeamMembers(ctx, organization.TeamReadRequest{Authentication: human.auth,
			OrganizationID: mapping.OrganizationID, TeamID: retained.Parent.Scope.TeamID, Limit: 10, CorrelationID: "directory-group-withdrawal-local-member"})
		if err != nil || len(page.TeamMembers) != 1 || page.TeamMembers[0].UserID != retained.Parent.Scope.UserID || !page.TeamMembers[0].Active {
			t.Fatal("the genuine current organization read lost the independently admitted local team member", err)
		}
	}
	assertLocalMember()
	currentSource := func() scimpg.DirectoryUserObservation {
		t.Helper()
		observation, err := source.groups.ObserveDirectorySource(ctx, source.config.Scope)
		if err != nil {
			t.Fatal(err)
		}
		states, err := source.groups.ReadDirectoryUserStates(ctx, observation, []scimpg.DirectoryUserTarget{{
			ResourceID: string(retained.Source.MemberResourceID), UserID: retained.Parent.Scope.UserID}})
		if err != nil || len(states) != 1 || states[0].State != scimpg.DirectoryMembershipUserActive {
			t.Fatal("the original active SCIM User changed during ordinary Group withdrawal", err)
		}
		return states[0]
	}
	userBefore := currentSource()
	observe := func() referenceDiscoveredGroupWithdrawalState {
		t.Helper()
		state := referenceDiscoveredGroupWithdrawalState{}
		state.generation, err = admin.Status(ctx, generation.ID)
		if err != nil {
			t.Fatal(err)
		}
		state.access, err = organizations.ObserveDirectoryTeamMembership(ctx, retained.Parent.Scope)
		if err != nil {
			t.Fatal(err)
		}
		args := []any{string(mapping.TenantID), string(mapping.OrganizationID), string(mapping.ProviderID), mapping.ConnectionID,
			string(retained.Parent.Scope.GroupID), string(retained.Parent.Scope.TeamID), string(retained.Parent.Scope.UserID), string(generation.ID)}
		if err := f.pool.Raw().QueryRow(ctx, referenceDiscoveredGroupWithdrawalStateSQL, args...).Scan(&state.preserved, &state.counts[0], &state.counts[1], &state.counts[2], &state.counts[3], &state.custodyEmpty); err != nil {
			t.Fatal("observe the exact contribution's independent source, membership and effect boundaries", err)
		}
		return state
	}
	before := observe()
	if before.generation.Checkpoint != predecessor || !before.access.Local || !before.access.Source || before.access.Version != retained.Parent.Version || !before.custodyEmpty {
		t.Fatal("withdrawal fixture lost its unchanged source contribution, local access or original predecessor")
	}
	if result, err := unselected.ApplyDiscoveredGroupWithdrawal(ctx, mapping.ProviderID, 128); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || observe() != before {
		t.Fatal("the explicit-input graph exposed the unselected discovered Group workflow", err)
	}
	// This public call receives only the known provider and bound. The genuine
	// source and retained parent, not a caller delta or preview, select the child.
	result, err := worker.ApplyDiscoveredGroupWithdrawal(ctx, mapping.ProviderID, 128)
	if err != nil || len(result.ChildOutcomes) != 1 || result.Checkpoint == ([32]byte{}) || result.Checkpoint == predecessor {
		t.Fatal("Reference did not withdraw the sole discovered ordinary contribution", err)
	}
	receipt := result.ChildOutcomes[0]
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding.CommandID == "" ||
		receipt.Binding.UserID != retained.Parent.Scope.UserID || receipt.Binding.TenantID != mapping.TenantID ||
		receipt.Binding.ActorKind != authorization.SubjectServiceAccount || receipt.Binding.ActorID != referenceDirectorySCIMActor ||
		receipt.Binding.OperationID != sso.DirectoryTeamMembershipOperation().OperationID || receipt.Feature == nil || receipt.Feature.Operation != sso.DirectoryTeamMembershipOperation() {
		t.Fatal("the result lost the exact ordinary source-account child attribution")
	}
	delta, err := sso.NewDirectoryGroupMembershipDelta(receipt.Binding.CommandID, string(retained.Parent.Scope.GroupID), string(retained.Source.MemberResourceID), sso.DirectoryMembershipRemove)
	if err != nil {
		t.Fatal(err)
	}
	batch := sso.DirectoryDeltaBatch{TenantID: mapping.TenantID, OrganizationID: mapping.OrganizationID, ProviderID: mapping.ProviderID,
		ConnectionID: mapping.ConnectionID, Generation: generation.Number, MappingVersion: mapping.MappingVersion,
		PredecessorCheckpoint: predecessor, Deltas: []sso.DirectoryDelta{delta}}
	if checkpoint, err := result.NextCheckpoint(batch); err != nil || checkpoint != result.Checkpoint {
		t.Fatal("the native successor does not bind the exact discovered Group removal", err)
	}
	after := observe()
	wantAccess := before.access
	wantAccess.Source, wantAccess.Version = false, before.access.Version+1
	wantGeneration := before.generation
	wantGeneration.Checkpoint, wantGeneration.Version = result.Checkpoint, before.generation.Version+2
	wantGeneration.ReadCount++
	wantGeneration.AppliedCount++
	wantCounts := before.counts
	for i := range wantCounts {
		wantCounts[i]++
	}
	if after.generation != wantGeneration || after.access != wantAccess || after.preserved != before.preserved || after.counts != wantCounts || !after.custodyEmpty || currentSource() != userBefore {
		t.Fatal("ordinary withdrawal changed independent access or User state, retained settled input, or repeated an effect")
	}
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: mapping.TenantID, OrganizationID: mapping.OrganizationID,
		ProviderID: organization.ID(mapping.ProviderID), ConnectionID: organization.ID(mapping.ConnectionID),
		SourceGeneration: generation.ProviderVersion, MappingVersion: mapping.MappingVersion}
	withdrawn, err := organizations.ObserveDirectoryTeamMemberInventory(ctx, scope, 1)
	wantRetained := retained
	wantRetained.Parent.Active, wantRetained.Parent.Version = false, retained.Parent.Version+1
	if err != nil || !withdrawn.Complete || len(withdrawn.Entries) != 1 || withdrawn.Entries[0] != wantRetained {
		t.Fatal("withdrawal lost the exact source provenance or changed a role/member incarnation", err)
	}
	assertLocalMember()
	if repeated, err := worker.ApplyDiscoveredGroupWithdrawal(ctx, mapping.ProviderID, 128); !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(repeated, sso.DirectoryApplyResult{}) || observe() != after {
		t.Fatal("the settled source contribution was selected or counted again", err)
	}
}

type referenceDiscoveredGroupWithdrawalState struct {
	generation   ssopg.DirectorySyncGeneration
	access       organizationpg.DirectoryTeamMembershipObservation
	preserved    string
	counts       [4]int64
	custodyEmpty bool
}

const referenceDiscoveredGroupWithdrawalStateSQL = `SELECT
 encode(sha256(convert_to(jsonb_build_array(
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM identity.users r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM scim.users r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM scim.groups r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.organizations r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.memberships r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_membership_grants r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.team_memberships r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_team_role_grants r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_team_grants r
   WHERE NOT(tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7)),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_team_member_sources r
   WHERE NOT(tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7))
 )::text,'UTF8')),'hex'),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM audit.records),(SELECT count(*) FROM outbox_messages),
 pending_original IS NULL AND pending_batch IS NULL FROM sso_providers.directory_sync_generations WHERE generation_id=$8`
