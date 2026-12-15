//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresDirectoryMixedPagedRoleWithdrawal(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryGroupRoleApply: true, directoryPagedRoleWithdrawal: true,
	})
}

type referencePagedDiscoveredRoleWithdrawalConsumer interface {
	ApplyPagedDiscoveredRoleWithdrawal(context.Context, sso.ProviderID, uint16, uint16) (sso.DirectoryApplyResult, error)
}

func applyReferencePagedDiscoveredRoleWithdrawal(t *testing.T, worker *reference.DirectoryMixedApplyService,
	ctx context.Context, provider sso.ProviderID, pageLimit, maximumPages uint16) (sso.DirectoryApplyResult, error) {
	t.Helper()
	consumer, ok := any(worker).(referencePagedDiscoveredRoleWithdrawalConsumer)
	if !ok {
		t.Fatal("Reference mixed worker cannot discover a bounded paged role withdrawal")
	}
	return consumer.ApplyPagedDiscoveredRoleWithdrawal(ctx, provider, pageLimit, maximumPages)
}

// Reuse the genuine original-browser/provider/SCIM/role journey. Its one
// retained role and independently assigned local permission precede this hook.
func proveReferencePagedDiscoveredRoleWithdrawal(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig,
	source referenceDirectorySCIMSource, mapping scimorganization.DirectoryRoleMappingConfig,
	generation ssopg.DirectorySyncGeneration, predecessor [32]byte, original organizationpg.DirectoryTeamInventoryEntry,
	organizations *organizationpg.Repository, human organizationTestHuman, status func() ssopg.DirectorySyncGeneration) {
	t.Helper()
	if _, ok := any((*reference.DirectoryMixedApplyService)(nil)).(referencePagedDiscoveredRoleWithdrawalConsumer); !ok {
		t.Fatal("Reference mixed worker cannot discover a bounded paged role withdrawal")
	}
	if len(mapping.Directory.Groups) != 1 || len(mapping.Directory.Members) != 1 || len(mapping.Roles) != 1 || !original.Active ||
		original.RetainedGrantVersion == 0 || original.Retained.Scope != original.Scope ||
		original.Retained.MemberResourceID != organization.ID(mapping.Directory.Members[0].MemberID) ||
		original.Scope.UserID != mapping.Directory.Members[0].UserID || original.Retained.RoleID != mapping.Roles[0].RoleID {
		t.Fatal("paged role withdrawal requires the genuine retained role and canonical active source User")
	}
	role, target := original.Retained.RoleID, original.Scope.UserID
	body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Independent paged-role source", "members": []map[string]string{{"type": "User", "value": string(original.Retained.MemberResourceID)}}})
	if err != nil {
		t.Fatal(err)
	}
	created, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupCreate, Credential: source.bearer,
		ContentType: "application/scim+json", IdempotencyKey: "reference-paged-role-sibling-group", Body: body})
	if err != nil {
		t.Fatal("create the second real canonical Group for the same role and User", err)
	}
	secondID := referenceDirectorySCIMResourceID(t, created, http.StatusCreated)
	mapping.Directory.Groups = append(append([]scimorganization.DirectoryGroupTeamMapping(nil), mapping.Directory.Groups...),
		scimorganization.DirectoryGroupTeamMapping{GroupID: secondID, TeamID: original.Scope.TeamID})
	mapping.Roles = append(append([]scimorganization.DirectoryGroupRoleMapping(nil), mapping.Roles...),
		scimorganization.DirectoryGroupRoleMapping{GroupID: secondID, TeamID: original.Scope.TeamID, RoleID: role})
	// The preview hook removed the original edge. Restore it through SCIM so
	// the earlier parent cannot be a candidate, regardless of generated ID order.
	replaceReferencePagedRoleEdge(t, ctx, source, string(original.Scope.GroupID), string(original.Retained.MemberResourceID), true, "reference-paged-role-original-restored")
	apply := reference.DirectoryMixedApplyConfiguration{
		Users: scimorganization.DirectoryUserMappingConfig{TenantID: mapping.Directory.TenantID, OrganizationID: mapping.Directory.OrganizationID,
			ProviderID: mapping.Directory.ProviderID, ConnectionID: mapping.Directory.ConnectionID, MappingVersion: mapping.Directory.MappingVersion,
			Members: mapping.Directory.Members, AllowWithdrawal: true},
		Roles: &mapping, Authorization: referenceDirectoryPolicy{}, ApplyAuthorization: referenceDiscoveredRoleWithdrawalPolicy{generation: generation.ID},
		MaximumMembers: 100, MaximumPerUser: 10, RetainPendingInput: true,
	}
	compose := func(inventory, retain bool, permission ssopg.DirectorySyncGroupAuthorization, dependencies reference.ReferenceDependencies) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		configuration := apply
		configuration.RetainPendingInput, configuration.ApplyAuthorization = retain, permission
		return composeReferenceDiscoveredRoleWithdrawal(t, c, dependencies, configs, source, mapping, configuration, inventory)
	}
	bind := func(inventory, retain bool, permission ssopg.DirectorySyncGroupAuthorization, dependencies reference.ReferenceDependencies) *reference.DirectoryMixedApplyService {
		t.Helper()
		_, features := compose(inventory, retain, permission, dependencies)
		if err := features.Initialize(ctx); err != nil {
			t.Fatal("initialize the selected genuine paged role graph", err)
		}
		worker, err := features.DirectoryMixedApply()
		if err != nil {
			t.Fatal(err)
		}
		return worker
	}
	stores, features := compose(true, true, apply.ApplyAuthorization, deps)
	installation := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "organization/postgres", "sso/postgres"})
	installation.CommandID, installation.IdempotencyKey = commandIDForReference(t), enterpriseKey(t, "directory-paged-role-mixed-history")
	if result, err := stores.ReferenceMigrationApply(ctx, installation); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("install only the existing mixed membership, successor and retained custody histories", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	worker, err := features.DirectoryMixedApply()
	if err != nil {
		t.Fatal(err)
	}
	delta, err := sso.NewDirectoryGroupMembershipDelta(commandIDForReference(t), secondID, string(original.Retained.MemberResourceID), sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := worker.Apply(ctx, ssopg.DirectoryMixedApplyRequest{GenerationID: generation.ID, ProviderID: generation.Provider,
		MappingVersion: generation.MappingVersion, PredecessorCheckpoint: predecessor, Deltas: []sso.DirectoryDelta{delta}})
	if err != nil || len(admitted.ChildOutcomes) != 1 || admitted.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || admitted.Checkpoint == predecessor {
		t.Fatal("admit the second genuine role parent through the mixed owner", err)
	}
	predecessor = admitted.Checkpoint
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	attribution, err := organizations.ObserveDirectoryTeamRoleAttribution(ctx, original.Scope, role)
	if err != nil {
		t.Fatal(err)
	}
	local, err := port.AddTeamMember(ctx, organization.AddTeamMemberOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "paged-role-independent-local-member"), OrganizationID: original.Scope.OrganizationID,
		OrganizationVersion: attribution.Membership.OrganizationVersion, TeamID: original.Scope.TeamID,
		TeamVersion: attribution.Membership.TeamVersion, UserID: target, OrganizationMemberVersion: attribution.Membership.MemberVersion,
		CorrelationID: "paged-role-independent-local-member"}, "127.0.0.1")
	if err != nil || local.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("admit independent local team membership through its ordinary owner", err)
	}
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: original.Scope.TenantID, OrganizationID: original.Scope.OrganizationID,
		ProviderID: original.Scope.ProviderID, ConnectionID: original.Scope.ConnectionID,
		SourceGeneration: generation.ProviderVersion, MappingVersion: generation.MappingVersion}
	first, err := organizations.ObserveDirectoryTeamRoleInventoryPage(ctx, scope, organizationpg.DirectoryTeamRoleInventoryCursor{}, 1)
	if err != nil || !first.More || len(first.Entries) != 1 {
		t.Fatal("the first real parent must require continuation", err)
	}
	last, err := organizations.ObserveDirectoryTeamRoleInventoryPage(ctx, scope, first.Next, 1)
	if err != nil || last.More || len(last.Entries) != 1 || first.Entries[0].Scope.GroupID >= last.Entries[0].Scope.GroupID {
		t.Fatal("the genuine second parent must be reachable only on the later page", err)
	}
	retained, siblingScope := last.Entries[0], first.Entries[0].Scope
	if retained.Retained.RoleID != role || retained.Retained.MemberResourceID != original.Retained.MemberResourceID || retained.Scope.UserID != target || !retained.Active {
		t.Fatal("the later parent did not retain the exact real role, User and source provenance")
	}
	replaceReferencePagedRoleEdge(t, ctx, source, string(retained.Scope.GroupID), string(retained.Retained.MemberResourceID), false, "reference-paged-role-target-withdrawn")
	observe := func() referenceDiscoveredRoleWithdrawalState {
		t.Helper()
		return observeReferenceDiscoveredRoleWithdrawal(t, ctx, f, source, retained, siblingScope, organizations, status())
	}
	before := observe()
	if before.generation.Checkpoint != predecessor || !before.target.Membership.Local || !before.target.Membership.Source || !before.sibling.Membership.Source || !before.custodyEmpty {
		t.Fatal("paged role fixture lost its exact source, local membership or original predecessor")
	}
	initial, err := applyReferencePagedDiscoveredRoleWithdrawal(t, worker, ctx, generation.Provider, 1, 1)
	if !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(initial, sso.DirectoryApplyResult{}) || observe() != before {
		t.Fatal("an ineligible first-page budget changed a real role, local grant or generation", err)
	}
	defaultWorker := bind(true, false, apply.ApplyAuthorization, deps)
	noInventory := bind(false, true, apply.ApplyAuthorization, deps)
	noPermission := bind(true, true, referenceDirectoryPolicy{}, deps)
	denied := func(want referenceDiscoveredRoleWithdrawalState) {
		t.Helper()
		for _, consumer := range []*reference.DirectoryMixedApplyService{defaultWorker, noInventory, noPermission} {
			result, err := applyReferencePagedDiscoveredRoleWithdrawal(t, consumer, ctx, generation.Provider, 1, 2)
			if !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || observe() != want {
				t.Fatal("unselected custody, inventory or current permission changed or exposed the paged role original", err)
			}
		}
	}
	denied(before)
	fault := new(completionCommitFault)
	faultDeps := deps
	faultDeps.PostgreSQL = referenceDiscoveredWithdrawalLostAdoptionPool(t, ctx, f.pool, fault)
	interrupted := bind(true, true, apply.ApplyAuthorization, faultDeps)
	fault.armed.Store(true)
	partial, err := applyReferencePagedDiscoveredRoleWithdrawal(t, interrupted, ctx, generation.Provider, 1, 2)
	if !fault.hit.Load() || !errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(partial, sso.DirectoryApplyResult{}) {
		t.Fatal("lose the later role original's durable adoption acknowledgment before child effects", err)
	}
	held := observe()
	wantHeld := before
	wantHeld.generation.State, wantHeld.generation.Version = ssopg.DirectorySyncReconciling, before.generation.Version+1
	wantHeld.original, wantHeld.custodyEmpty = held.original, false
	if held != wantHeld || len(held.original) != 64 {
		t.Fatal("lost adoption changed a role, sibling, User, local grant or effect count instead of retaining one original")
	}
	denied(held)
	var pageReads atomic.Uint32
	recoveryDeps := deps
	recoveryDeps.PostgreSQL = referencePagedRoleInventoryReadPool(t, ctx, f.pool, &pageReads)
	restarted := bind(true, true, apply.ApplyAuthorization, recoveryDeps)
	result, err := applyReferencePagedDiscoveredRoleWithdrawal(t, restarted, ctx, generation.Provider, 1, 1)
	if err != nil || len(result.ChildOutcomes) != 1 || result.Checkpoint == ([32]byte{}) || result.Checkpoint == predecessor || pageReads.Load() != 0 {
		t.Fatal("fresh Reference graph did not recover its one original under a smaller budget before any page read", err, pageReads.Load())
	}
	receipt := result.ChildOutcomes[0]
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding.CommandID == "" ||
		receipt.Binding.UserID != target || receipt.Binding.TenantID != retained.Scope.TenantID ||
		receipt.Binding.ActorKind != authorization.SubjectServiceAccount || receipt.Binding.ActorID != referenceDirectorySCIMActor ||
		receipt.Binding.OperationID != sso.DirectoryTeamMembershipOperation().OperationID || receipt.Feature == nil || receipt.Feature.Operation != sso.DirectoryTeamMembershipOperation() {
		t.Fatal("the recovered later-page role child lost its exact source-account operation attribution")
	}
	withdrawal, err := sso.NewDirectoryGroupMembershipDelta(receipt.Binding.CommandID, string(retained.Scope.GroupID), string(retained.Retained.MemberResourceID), sso.DirectoryMembershipRemove)
	if err != nil {
		t.Fatal(err)
	}
	batch := sso.DirectoryDeltaBatch{TenantID: retained.Scope.TenantID, OrganizationID: retained.Scope.OrganizationID, ProviderID: generation.Provider,
		ConnectionID: mapping.Directory.ConnectionID, Generation: generation.Number, MappingVersion: generation.MappingVersion,
		PredecessorCheckpoint: predecessor, Deltas: []sso.DirectoryDelta{withdrawal}}
	if checkpoint, err := result.NextCheckpoint(batch); err != nil || checkpoint != result.Checkpoint {
		t.Fatal("the successor did not bind the exact original later-page role and predecessor", err)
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
		t.Fatal("later-page role recovery changed an independent grant or User, retained settled input or repeated an effect")
	}
	if repeated, err := applyReferencePagedDiscoveredRoleWithdrawal(t, restarted, ctx, generation.Provider, 1, 2); !errors.Is(err, sso.ErrDirectoryReconciliation) ||
		!reflect.DeepEqual(repeated, sso.DirectoryApplyResult{}) || observe() != after {
		t.Fatal("the settled later-page role was selected or counted again", err)
	}
}

func replaceReferencePagedRoleEdge(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource, group, resource string, present bool, key string) {
	t.Helper()
	current, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupGet, Credential: source.bearer, ResourceID: group})
	if err != nil || current.Status != http.StatusOK {
		t.Fatal("read the exact canonical role Group before its supported replacement", err)
	}
	members := []map[string]string{}
	if present {
		members = append(members, map[string]string{"type": "User", "value": resource})
	}
	body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "displayName": "Paged role source", "members": members})
	if err != nil {
		t.Fatal(err)
	}
	changed, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupReplace, Credential: source.bearer, ResourceID: group,
		IfMatch: current.ETag, ContentType: "application/scim+json", IdempotencyKey: key, Body: body})
	if err != nil || changed.Status != http.StatusOK {
		t.Fatal("replace only the real role source's direct Group edge through SCIM", err)
	}
}

type referencePagedRoleInventoryTrace struct{ reads *atomic.Uint32 }

func (trace referencePagedRoleInventoryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if len(query.Args) == 10 && strings.Contains(query.SQL, "LEFT JOIN page p ON true") && strings.Contains(query.SQL, "directory_team_role_grants") {
		trace.reads.Add(1)
	}
	return ctx
}

func (referencePagedRoleInventoryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func referencePagedRoleInventoryReadPool(t *testing.T, ctx context.Context, pool *database.Pool, reads *atomic.Uint32) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 4, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Tracer = referencePagedRoleInventoryTrace{reads: reads}
		return nil
	}})
	if err != nil {
		t.Fatal("observe original recovery through the same real disposable PostgreSQL", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := traced.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	return traced
}
