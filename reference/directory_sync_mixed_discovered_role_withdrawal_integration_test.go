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

func TestReferencePostgresDirectoryMixedDiscoveredRoleWithdrawal(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryGroupRoleApply: true, directoryDiscoveredRoleWithdrawal: true,
	})
}

type referenceDiscoveredRoleWithdrawalConsumer interface {
	ApplyDiscoveredRoleWithdrawal(context.Context, sso.ProviderID, uint16) (sso.DirectoryApplyResult, error)
}

type referenceDiscoveredRoleWithdrawalPolicy struct {
	referenceDirectoryPolicy
	generation identity.CommandID
}

func (p referenceDiscoveredRoleWithdrawalPolicy) ObserveDirectoryGroupAuthorization(ctx context.Context, d authorization.DecisionContext, version uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	if d.Request.Action != "identity.sso.directory-sync-inspect-retained-role-inventory-drift" {
		return p.referenceDirectoryPolicy.ObserveDirectoryGroupAuthorization(ctx, d, version)
	}
	if ctx.Err() != nil || d.Validate() != nil {
		return ssopg.ProviderUpdateAuthorizationEvidence{}, authorization.ErrDecisionUnavailable
	}
	outcome := authorization.Deny
	if d.PolicyRevision == 9 && d.Request.Tenant == otpTenant && d.Request.Subject.Kind == authorization.SubjectServiceAccount &&
		d.Request.Subject.ID == referenceDirectorySCIMActor && d.Request.Resource.Type == "sso.directory-generation" &&
		d.Request.Resource.ID == authorization.ResourceID(p.generation) {
		outcome = authorization.Allow
	}
	return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision},
		ActorAuthorizationVersion: version, ValidUntil: d.Request.Environment.Time.Add(15 * time.Second)}, nil
}

// The preceding preview supplies a real active canonical User, absent direct
// Group edge, retained role contribution and independently assigned local role.
func proveReferenceDiscoveredRoleWithdrawal(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig,
	source referenceDirectorySCIMSource, mapping scimorganization.DirectoryRoleMappingConfig,
	generation ssopg.DirectorySyncGeneration, predecessor [32]byte, retained organizationpg.DirectoryTeamInventoryEntry,
	organizations *organizationpg.Repository, human organizationTestHuman, status func() ssopg.DirectorySyncGeneration) {
	t.Helper()
	if len(mapping.Directory.Groups) != 1 || len(mapping.Directory.Members) != 1 || len(mapping.Roles) != 1 || !retained.Active ||
		retained.RetainedGrantVersion == 0 || retained.Retained.Scope != retained.Scope ||
		retained.Retained.MemberResourceID != organization.ID(mapping.Directory.Members[0].MemberID) ||
		retained.Scope.UserID != mapping.Directory.Members[0].UserID || retained.Retained.RoleID != mapping.Roles[0].RoleID {
		t.Fatal("role withdrawal requires the genuine retained role and canonical active source User")
	}
	role, target := retained.Retained.RoleID, retained.Scope.UserID
	body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Independent discovered-role source", "members": []map[string]string{{"type": "User", "value": string(retained.Retained.MemberResourceID)}}})
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupCreate, Credential: source.bearer,
		ContentType: "application/scim+json", IdempotencyKey: "reference-discovered-role-sibling-group", Body: body})
	if err != nil {
		t.Fatal("create the independent real Group source for the same role and User", err)
	}
	siblingID := referenceDirectorySCIMResourceID(t, sibling, http.StatusCreated)
	mapping.Directory.Groups = append(append([]scimorganization.DirectoryGroupTeamMapping(nil), mapping.Directory.Groups...),
		scimorganization.DirectoryGroupTeamMapping{GroupID: siblingID, TeamID: retained.Scope.TeamID})
	mapping.Roles = append(append([]scimorganization.DirectoryGroupRoleMapping(nil), mapping.Roles...),
		scimorganization.DirectoryGroupRoleMapping{GroupID: siblingID, TeamID: retained.Scope.TeamID, RoleID: role})
	apply := reference.DirectoryMixedApplyConfiguration{
		Users: scimorganization.DirectoryUserMappingConfig{TenantID: mapping.Directory.TenantID, OrganizationID: mapping.Directory.OrganizationID,
			ProviderID: mapping.Directory.ProviderID, ConnectionID: mapping.Directory.ConnectionID, MappingVersion: mapping.Directory.MappingVersion,
			Members: mapping.Directory.Members, AllowWithdrawal: true},
		Roles: &mapping, Authorization: referenceDirectoryPolicy{},
		ApplyAuthorization: referenceDiscoveredRoleWithdrawalPolicy{generation: generation.ID},
		MaximumMembers:     100, MaximumPerUser: 10, RetainPendingInput: true,
	}
	compose := func(inventory, retain bool, permission ssopg.DirectorySyncGroupAuthorization, dependencies reference.ReferenceDependencies) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		configuration := apply
		configuration.RetainPendingInput, configuration.ApplyAuthorization = retain, permission
		return composeReferenceDiscoveredRoleWithdrawal(t, c, dependencies, configs, source, mapping, configuration, inventory)
	}
	bind := func(inventory, retain bool, permission ssopg.DirectorySyncGroupAuthorization, dependencies reference.ReferenceDependencies) referenceDiscoveredRoleWithdrawalConsumer {
		t.Helper()
		_, features := compose(inventory, retain, permission, dependencies)
		if err := features.Initialize(ctx); err != nil {
			t.Fatal("initialize the selected mixed role source", err)
		}
		worker, err := features.DirectoryMixedApply()
		if err != nil {
			t.Fatal(err)
		}
		consumer, ok := any(worker).(referenceDiscoveredRoleWithdrawalConsumer)
		if !ok {
			t.Fatal("Reference mixed worker cannot discover a role withdrawal")
		}
		return consumer
	}
	stores, features := compose(true, true, apply.ApplyAuthorization, deps)
	installation := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "organization/postgres", "sso/postgres"})
	installation.CommandID, installation.IdempotencyKey = commandIDForReference(t), enterpriseKey(t, "directory-role-withdrawal-mixed-history")
	if result, err := stores.ReferenceMigrationApply(ctx, installation); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("install the existing mixed membership, successor and retained custody histories", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	worker, err := features.DirectoryMixedApply()
	if err != nil {
		t.Fatal(err)
	}
	delta, err := sso.NewDirectoryGroupMembershipDelta(commandIDForReference(t), siblingID, string(retained.Retained.MemberResourceID), sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := worker.Apply(ctx, ssopg.DirectoryMixedApplyRequest{GenerationID: generation.ID, ProviderID: generation.Provider,
		MappingVersion: generation.MappingVersion, PredecessorCheckpoint: predecessor, Deltas: []sso.DirectoryDelta{delta}})
	if err != nil || len(admitted.ChildOutcomes) != 1 || admitted.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || admitted.Checkpoint == predecessor {
		t.Fatal("admit the independent real role contribution through the mixed owner", err)
	}
	predecessor = admitted.Checkpoint
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	attribution, err := organizations.ObserveDirectoryTeamRoleAttribution(ctx, retained.Scope, role)
	if err != nil {
		t.Fatal(err)
	}
	local, err := port.AddTeamMember(ctx, organization.AddTeamMemberOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "discovered-role-local-team-member"), OrganizationID: retained.Scope.OrganizationID,
		OrganizationVersion: attribution.Membership.OrganizationVersion, TeamID: retained.Scope.TeamID,
		TeamVersion: attribution.Membership.TeamVersion, UserID: target, OrganizationMemberVersion: attribution.Membership.MemberVersion,
		CorrelationID: "discovered-role-local-team-member"}, "127.0.0.1")
	if err != nil || local.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("admit an independent local team membership through the organization owner", err)
	}
	siblingScope := retained.Scope
	siblingScope.GroupID = organization.ID(siblingID)
	observe := func() referenceDiscoveredRoleWithdrawalState {
		t.Helper()
		return observeReferenceDiscoveredRoleWithdrawal(t, ctx, f, source, retained, siblingScope, organizations, status())
	}
	before := observe()
	if before.generation.Checkpoint != predecessor || !before.target.Membership.Local || !before.target.Membership.Source ||
		!before.sibling.Membership.Source || before.target.Retained != retained.Retained || !before.custodyEmpty {
		t.Fatal("the genuine role fixture lost its original, local membership or independent source")
	}
	defaultWorker := bind(true, false, apply.ApplyAuthorization, deps)
	noInventory := bind(false, true, apply.ApplyAuthorization, deps)
	noPermission := bind(true, true, referenceDirectoryPolicy{}, deps)
	denied := func(want referenceDiscoveredRoleWithdrawalState) {
		t.Helper()
		for _, consumer := range []referenceDiscoveredRoleWithdrawalConsumer{defaultWorker, noInventory, noPermission} {
			if result, err := consumer.ApplyDiscoveredRoleWithdrawal(ctx, generation.Provider, 128); !errors.Is(err, sso.ErrForbidden) ||
				!reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || observe() != want {
				t.Fatal("unselected custody, inventory or inventory permission changed or exposed the original role contribution", err)
			}
		}
	}
	denied(before)
	fault := new(completionCommitFault)
	faultDeps := deps
	faultDeps.PostgreSQL = referenceDiscoveredWithdrawalLostAdoptionPool(t, ctx, f.pool, fault)
	interrupted := bind(true, true, apply.ApplyAuthorization, faultDeps)
	fault.armed.Store(true)
	partial, err := interrupted.ApplyDiscoveredRoleWithdrawal(ctx, generation.Provider, 128)
	if !fault.hit.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(partial, sso.DirectoryApplyResult{}) {
		t.Fatal("lose the actual durable original-adoption acknowledgment before role effects", err)
	}
	held := observe()
	wantHeld := before
	wantHeld.generation.State, wantHeld.generation.Version = ssopg.DirectorySyncReconciling, before.generation.Version+1
	wantHeld.original, wantHeld.custodyEmpty = held.original, false
	if held != wantHeld || len(held.original) != 64 {
		t.Fatal("unknown adoption replaced the original or changed a role, source, User, child journal, audit or event")
	}
	denied(held)
	restarted := bind(true, true, apply.ApplyAuthorization, deps)
	// The fresh graph receives only the known provider and a smaller bound.
	// The two retained parents no longer fit discovery; custody must win first.
	result, err := restarted.ApplyDiscoveredRoleWithdrawal(ctx, generation.Provider, 1)
	if err != nil || len(result.ChildOutcomes) != 1 || result.Checkpoint == ([32]byte{}) || result.Checkpoint == predecessor {
		t.Fatal("fresh Reference graph did not recover its exact original role withdrawal before rediscovery", err)
	}
	receipt := result.ChildOutcomes[0]
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding.CommandID == "" ||
		receipt.Binding.UserID != target || receipt.Binding.TenantID != retained.Scope.TenantID ||
		receipt.Binding.ActorKind != authorization.SubjectServiceAccount || receipt.Binding.ActorID != referenceDirectorySCIMActor ||
		receipt.Binding.OperationID != sso.DirectoryTeamMembershipOperation().OperationID || receipt.Feature == nil || receipt.Feature.Operation != sso.DirectoryTeamMembershipOperation() {
		t.Fatal("the recovered role child lost its exact source-account operation attribution")
	}
	withdrawal, err := sso.NewDirectoryGroupMembershipDelta(receipt.Binding.CommandID, string(retained.Scope.GroupID), string(retained.Retained.MemberResourceID), sso.DirectoryMembershipRemove)
	if err != nil {
		t.Fatal(err)
	}
	batch := sso.DirectoryDeltaBatch{TenantID: retained.Scope.TenantID, OrganizationID: retained.Scope.OrganizationID,
		ProviderID: generation.Provider, ConnectionID: mapping.Directory.ConnectionID, Generation: generation.Number,
		MappingVersion: generation.MappingVersion, PredecessorCheckpoint: predecessor, Deltas: []sso.DirectoryDelta{withdrawal}}
	if checkpoint, err := result.NextCheckpoint(batch); err != nil || checkpoint != result.Checkpoint {
		t.Fatal("the successor did not bind the exact original role edge and predecessor", err)
	}
	after := observe()
	wantGeneration := before.generation
	wantGeneration.Checkpoint, wantGeneration.Version = result.Checkpoint, before.generation.Version+2
	wantGeneration.ReadCount++
	wantGeneration.AppliedCount++
	wantCounts := before.counts
	for i := range wantCounts {
		wantCounts[i]++
	}
	wantTarget := before.target
	wantTarget.Membership.Source, wantTarget.Membership.Version = false, before.target.Membership.Version+1
	wantTarget.Membership.OrganizationVersion++
	wantTarget.Membership.MemberAuthorizationVersion++
	wantTarget.Retained, wantTarget.RetainedGrantVersion, wantTarget.RetainedBindingVersion = organizationpg.DirectoryTeamRoleSource{}, 0, 0
	wantSibling := before.sibling
	wantSibling.Membership.OrganizationVersion++
	wantSibling.Membership.MemberAuthorizationVersion++
	if after.generation != wantGeneration || after.target != wantTarget || after.sibling != wantSibling || after.user != before.user ||
		after.preserved != before.preserved || after.counts != wantCounts || !after.custodyEmpty || after.original != "" {
		t.Fatal("role recovery changed an independent local/source grant or User, retained settled input or repeated an effect")
	}
	if repeated, err := restarted.ApplyDiscoveredRoleWithdrawal(ctx, generation.Provider, 128); !errors.Is(err, sso.ErrDirectoryReconciliation) ||
		!reflect.DeepEqual(repeated, sso.DirectoryApplyResult{}) || observe() != after {
		t.Fatal("the settled role withdrawal was selected or counted again", err)
	}
}

func composeReferenceDiscoveredRoleWithdrawal(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	configs []deliverypg.WorkerConfig, source referenceDirectorySCIMSource, mapping scimorganization.DirectoryRoleMappingConfig,
	apply reference.DirectoryMixedApplyConfiguration, inventory bool) (reference.StoreSet, reference.FeatureSet) {
	t.Helper()
	selected, directory := c, *c.DirectorySync
	directory.ConnectionID, directory.RequireSCIMSourceForStart, directory.ManagedSCIMStartSource = mapping.Directory.ConnectionID, false, nil
	directory.GroupSource = &reference.DirectoryGroupSourceConfiguration{SCIM: source.config, MaximumMembers: scim.DefaultGroupMembers,
		Roles: &reference.DirectoryGroupRoleConfiguration{Apply: &reference.DirectoryGroupRoleApplyConfiguration{
			Mapping: mapping, Authorization: referenceDirectoryPolicy{}, ApplyAuthorization: referenceDirectoryPolicy{},
		}}, Mixed: &reference.DirectoryMixedConfiguration{Apply: &apply, RetainPendingInputHistory: true}}
	selected.DirectorySync, selected.HTTPDirectorySync = &directory, nil
	var stores reference.StoreSet
	var err error
	if inventory {
		stores, err = reference.ComposeStoresWithDirectoryRoleInventory(selected, deps, reference.DirectoryRoleInventoryValidate)
	} else {
		stores, err = reference.ComposeStores(selected, deps)
	}
	if err != nil {
		t.Fatal("compose the genuine mixed role source without substituting stores or authority", err)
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

func observeReferenceDiscoveredRoleWithdrawal(t *testing.T, ctx context.Context, f liveStores,
	source referenceDirectorySCIMSource, retained organizationpg.DirectoryTeamInventoryEntry, siblingScope organizationpg.DirectoryTeamGrantScope,
	organizations *organizationpg.Repository, generation ssopg.DirectorySyncGeneration) referenceDiscoveredRoleWithdrawalState {
	t.Helper()
	role, target := retained.Retained.RoleID, retained.Scope.UserID
	state := referenceDiscoveredRoleWithdrawalState{generation: generation}
	var err error
	state.target, err = organizations.ObserveDirectoryTeamRoleAttribution(ctx, retained.Scope, role)
	if err != nil {
		t.Fatal(err)
	}
	state.sibling, err = organizations.ObserveDirectoryTeamRoleAttribution(ctx, siblingScope, role)
	if err != nil {
		t.Fatal(err)
	}
	observation, err := source.groups.ObserveDirectorySource(ctx, source.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	users, err := source.groups.ReadDirectoryUserStates(ctx, observation, []scimpg.DirectoryUserTarget{{ResourceID: string(retained.Retained.MemberResourceID), UserID: target}})
	if err != nil || len(users) != 1 || users[0].State != scimpg.DirectoryMembershipUserActive {
		t.Fatal("the role withdrawal must retain its exact active canonical source User", err)
	}
	state.user = users[0]
	view, err := organizations.Read(ctx, organization.Query{Operation: organization.CheckPermission, TenantID: retained.Scope.TenantID,
		OrganizationID: retained.Scope.OrganizationID, ActorID: target, Limit: 10})
	if err != nil || len(view.DynamicRoles) != 1 || view.DynamicRoles[0].ID != role {
		t.Fatal("the independently assigned local role no longer grants its real permission projection", err)
	}
	if err := f.pool.Raw().QueryRow(ctx, referenceDiscoveredRoleWithdrawalStateSQL, string(retained.Scope.GroupID), string(generation.ID)).Scan(
		&state.preserved, &state.original, &state.custodyEmpty, &state.counts[0], &state.counts[1], &state.counts[2], &state.counts[3]); err != nil {
		t.Fatal("observe the exact role original, independent controls and protected effects", err)
	}
	return state
}

type referenceDiscoveredRoleWithdrawalState struct {
	generation          ssopg.DirectorySyncGeneration
	target, sibling     organizationpg.DirectoryTeamRoleAttribution
	user                scimpg.DirectoryUserObservation
	preserved, original string
	counts              [4]int64
	custodyEmpty        bool
}

const referenceDiscoveredRoleWithdrawalStateSQL = `SELECT
 encode(sha256(convert_to(jsonb_build_array(
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM identity.users r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM scim.users r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM scim.groups r),
  (SELECT jsonb_agg(to_jsonb(r)-'version' ORDER BY to_jsonb(r)::text) FROM organization.organizations r),
  (SELECT jsonb_agg(to_jsonb(r)-'authorization_version' ORDER BY to_jsonb(r)::text) FROM organization.memberships r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.team_memberships r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.role_bindings r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.custom_roles r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.team_role_bindings r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_team_grants r WHERE r.group_id<>$1),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_team_role_grants r WHERE r.group_id<>$1)
 )::text,'UTF8')),'hex'),
 COALESCE(encode(sha256(pending_original),'hex'),''), pending_original IS NULL AND pending_batch IS NULL,
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM audit.records),(SELECT count(*) FROM outbox_messages)
 FROM sso_providers.directory_sync_generations WHERE generation_id=$2`
