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
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresDirectoryMixedPagedGroupWithdrawal(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryGroupApply: true, directoryPagedGroupWithdrawal: true,
	})
}

type referencePagedGroupWithdrawalConsumer interface {
	ApplyPagedDiscoveredGroupWithdrawal(context.Context, sso.ProviderID, uint16, uint16) (sso.DirectoryApplyResult, error)
}

func proveReferencePagedGroupWithdrawal(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig,
	source referenceDirectorySCIMSource, mapping scimorganization.DirectoryMappingConfig,
	generation ssopg.DirectorySyncGeneration, predecessor [32]byte, retained organizationpg.DirectoryTeamMemberInventoryEntry,
	organizations *organizationpg.Repository, admin *ssopg.DirectorySyncService, human organizationTestHuman) {
	t.Helper()
	if len(mapping.Groups) != 1 || len(mapping.Members) != 1 || !retained.Parent.Active || retained.Parent.RetainedGrantVersion != 0 ||
		retained.Source.MemberResourceID != organization.ID(mapping.Members[0].MemberID) || retained.Parent.Scope.UserID != mapping.Members[0].UserID {
		t.Fatal("paged withdrawal requires the genuine ordinary grant and its canonical active source User")
	}
	member, team := mapping.Members[0], retained.Parent.Scope.TeamID
	localRoles := *c.Organization
	localRoles.Core.DynamicRoles = organization.DynamicRoleConfig{Version: 1, MaximumRoles: 10,
		Catalog: []organization.Permission{{ID: "document-read", Action: "document.read", ResourceType: "document"}}}
	localRoles.DirectRoleBindings = true
	c.Organization = &localRoles
	body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Paged ordinary source", "members": []map[string]string{{"type": "User", "value": member.MemberID}}})
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupCreate, Credential: source.bearer,
		ContentType: "application/scim+json", IdempotencyKey: "reference-paged-group-sibling", Body: body})
	if err != nil {
		t.Fatal("create the second real ordinary Group edge", err)
	}
	siblingID := referenceDirectorySCIMResourceID(t, sibling, http.StatusCreated)
	mapping.Groups = append(append([]scimorganization.DirectoryGroupTeamMapping(nil), mapping.Groups...),
		scimorganization.DirectoryGroupTeamMapping{GroupID: siblingID, TeamID: team})
	apply := reference.DirectoryMixedApplyConfiguration{
		Users: scimorganization.DirectoryUserMappingConfig{TenantID: mapping.TenantID, OrganizationID: mapping.OrganizationID,
			ProviderID: mapping.ProviderID, ConnectionID: mapping.ConnectionID, MappingVersion: mapping.MappingVersion,
			Members: mapping.Members, AllowWithdrawal: true},
		Groups: &mapping, Authorization: referenceDirectoryPolicy{},
		ApplyAuthorization: referenceRetainedMemberInventoryPolicy{generation: generation.ID},
		MaximumMembers:     100, MaximumPerUser: 10, RetainPendingInput: true,
	}
	compose := func(inventory, retain bool, permission ssopg.DirectorySyncGroupAuthorization, dependencies reference.ReferenceDependencies) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		selected, directory := c, *c.DirectorySync
		configuration := apply
		configuration.RetainPendingInput, configuration.ApplyAuthorization = retain, permission
		directory.ConnectionID, directory.RequireSCIMSourceForStart, directory.ManagedSCIMStartSource = mapping.ConnectionID, false, nil
		directory.GroupSource = &reference.DirectoryGroupSourceConfiguration{SCIM: source.config, MaximumMembers: scim.DefaultGroupMembers,
			Apply: &reference.DirectoryGroupApplyConfiguration{Mapping: mapping, Authorization: referenceDirectoryPolicy{}, ApplyAuthorization: referenceDirectoryPolicy{}},
			Mixed: &reference.DirectoryMixedConfiguration{Apply: &configuration, RetainPendingInputHistory: true}}
		selected.DirectorySync, selected.HTTPDirectorySync = &directory, nil
		var stores reference.StoreSet
		var err error
		if inventory {
			stores, err = reference.ComposeStoresWithDirectoryMemberInventory(selected, dependencies, reference.DirectoryMemberInventoryValidate)
		} else {
			stores, err = reference.ComposeStores(selected, dependencies)
		}
		if err != nil {
			t.Fatal("compose the genuine bounded ordinary Group consumer", err)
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
	bind := func(inventory, retain bool, permission ssopg.DirectorySyncGroupAuthorization, dependencies reference.ReferenceDependencies) referencePagedGroupWithdrawalConsumer {
		t.Helper()
		_, features := compose(inventory, retain, permission, dependencies)
		if err := features.Initialize(ctx); err != nil {
			t.Fatal(err)
		}
		worker, err := features.DirectoryMixedApply()
		if err != nil {
			t.Fatal(err)
		}
		consumer, ok := any(worker).(referencePagedGroupWithdrawalConsumer)
		if !ok {
			t.Fatal("Reference mixed worker cannot discover a bounded paged ordinary Group withdrawal")
		}
		return consumer
	}
	stores, features := compose(true, true, apply.ApplyAuthorization, deps)
	installation := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "organization/postgres", "sso/postgres"})
	installation.CommandID, installation.IdempotencyKey = commandIDForReference(t), enterpriseKey(t, "paged-group-mixed-history")
	if result, err := stores.ReferenceMigrationApply(ctx, installation); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("install the existing mixed histories through their saved Reference plan", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	ordinary, err := features.DirectoryGroupApply()
	if err != nil {
		t.Fatal(err)
	}
	delta, err := sso.NewDirectoryGroupMembershipDelta(commandIDForReference(t), siblingID, member.MemberID, sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := ordinary.Apply(ctx, ssopg.DirectoryGroupApplyRequest{GenerationID: generation.ID, ProviderID: generation.Provider,
		MappingVersion: generation.MappingVersion, PredecessorCheckpoint: predecessor, Deltas: []sso.DirectoryDelta{delta}})
	if err != nil || len(admitted.ChildOutcomes) != 1 || admitted.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted || admitted.Checkpoint == predecessor {
		t.Fatal("admit the second genuine ordinary contribution with its native member-source provenance", err)
	}
	predecessor = admitted.Checkpoint
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: mapping.TenantID, OrganizationID: mapping.OrganizationID,
		ProviderID: organization.ID(mapping.ProviderID), ConnectionID: organization.ID(mapping.ConnectionID),
		SourceGeneration: generation.ProviderVersion, MappingVersion: mapping.MappingVersion}
	first, err := organizations.ObserveDirectoryTeamMemberInventoryPage(ctx, scope, organizationpg.DirectoryTeamMemberInventoryCursor{}, 1)
	if err != nil || len(first.Entries) != 1 || !first.More || first.Next == (organizationpg.DirectoryTeamMemberInventoryCursor{}) {
		t.Fatal("the real ordinary parent inventory did not retain a bounded first page", err)
	}
	second, err := organizations.ObserveDirectoryTeamMemberInventoryPage(ctx, scope, first.Next, 1)
	if err != nil || len(second.Entries) != 1 || second.More || second.Entries[0].Parent.Scope == first.Entries[0].Parent.Scope {
		t.Fatal("the second real ordinary contribution must be beyond the initial page", err)
	}
	retained, control := second.Entries[0], first.Entries[0]
	for _, entry := range []organizationpg.DirectoryTeamMemberInventoryEntry{control, retained} {
		if !entry.Parent.Active || entry.Parent.RetainedGrantVersion != 0 || entry.Source.Scope != entry.Parent.Scope ||
			entry.Source.MemberResourceID != organization.ID(member.MemberID) || entry.Source.ProviderVersion != generation.ProviderVersion ||
			entry.Source.MappingVersion != generation.MappingVersion {
			t.Fatal("both genuine ordinary parents must retain their exact native source provenance")
		}
	}
	// Restore the old edge if it is first, then withdraw only the second native
	// page's exact edge. Random SCIM IDs must not decide whether this proof runs.
	for _, entry := range []organizationpg.DirectoryTeamMemberInventoryEntry{control, retained} {
		groupID := string(entry.Parent.Scope.GroupID)
		current, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupGet, Credential: source.bearer, ResourceID: groupID})
		if err != nil || current.Status != http.StatusOK {
			t.Fatal(err)
		}
		groupBody := body
		if entry.Parent.Scope == retained.Parent.Scope {
			groupBody = []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Paged ordinary source","members":[]}`)
		}
		changed, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupReplace, Credential: source.bearer,
			ResourceID: groupID, IfMatch: current.ETag, ContentType: "application/scim+json", Body: groupBody,
			IdempotencyKey: "reference-paged-group-edge-" + groupID})
		if err != nil || changed.Status != http.StatusOK {
			t.Fatal("establish an actually present first edge and absent second edge through SCIM", err)
		}
	}
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	epoch := func() uint64 {
		t.Helper()
		current, err := organizations.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{TenantID: mapping.TenantID, OrganizationID: mapping.OrganizationID})
		if err != nil {
			t.Fatal(err)
		}
		return current.Version
	}
	roleID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	role := organization.ID(roleID)
	if result, err := port.CreateDynamicRole(ctx, organization.CreateDynamicRoleOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "paged-group-local-role"), OrganizationID: mapping.OrganizationID, OrganizationVersion: epoch(),
		RoleID: role, Name: "Independent paged Group reader", Statements: []organization.RoleStatement{{PermissionID: "document-read", ResourceID: "one", Effect: authorization.Allow}},
		CorrelationID: "paged-group-local-role"}, "127.0.0.1"); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create an independent real local role", err)
	}
	if result, err := port.AssignDynamicRole(ctx, organization.AssignDynamicRoleOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "paged-group-local-role-binding"), OrganizationID: mapping.OrganizationID, OrganizationVersion: epoch(),
		RoleID: role, RoleVersion: 1, UserID: member.UserID, OrganizationMemberVersion: 1, CorrelationID: "paged-group-local-role-binding"}, "127.0.0.1"); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("assign the independent local role through the organization owner", err)
	}
	observe := func() referencePagedGroupWithdrawalState {
		t.Helper()
		state := referencePagedGroupWithdrawalState{}
		state.generation, err = admin.Status(ctx, generation.ID)
		if err != nil {
			t.Fatal(err)
		}
		state.access, err = organizations.ObserveDirectoryTeamMembership(ctx, retained.Parent.Scope)
		if err != nil {
			t.Fatal(err)
		}
		state.control, err = organizations.ObserveDirectoryTeamMembership(ctx, control.Parent.Scope)
		if err != nil {
			t.Fatal(err)
		}
		observation, err := source.groups.ObserveDirectorySource(ctx, source.config.Scope)
		if err != nil {
			t.Fatal(err)
		}
		users, err := source.groups.ReadDirectoryUserStates(ctx, observation, []scimpg.DirectoryUserTarget{{ResourceID: member.MemberID, UserID: member.UserID}})
		if err != nil || len(users) != 1 || users[0].State != scimpg.DirectoryMembershipUserActive {
			t.Fatal("ordinary Group withdrawal must retain the exact active canonical User", err)
		}
		state.user = users[0]
		view, err := organizations.Read(ctx, organization.Query{Operation: organization.CheckPermission, TenantID: mapping.TenantID,
			OrganizationID: mapping.OrganizationID, ActorID: member.UserID, Limit: 10})
		if err != nil || len(view.DynamicRoles) != 1 || view.DynamicRoles[0].ID != role {
			t.Fatal("the independent local role lost its current permission projection", err)
		}
		args := []any{string(mapping.TenantID), string(mapping.OrganizationID), string(mapping.ProviderID), mapping.ConnectionID,
			string(retained.Parent.Scope.GroupID), string(team), string(member.UserID), string(generation.ID)}
		if err := f.pool.Raw().QueryRow(ctx, referenceDiscoveredGroupWithdrawalStateSQL, args...).Scan(&state.preserved,
			&state.counts[0], &state.counts[1], &state.counts[2], &state.counts[3], &state.custodyEmpty); err != nil {
			t.Fatal(err)
		}
		if err := f.pool.Raw().QueryRow(ctx, referencePagedGroupWithdrawalCustodySQL, string(generation.ID)).Scan(&state.roles, &state.original); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := observe()
	if before.generation.Checkpoint != predecessor || !before.access.Local || !before.access.Source || !before.control.Source || !before.custodyEmpty {
		t.Fatal("the ordinary target lost its independent local membership, sibling contribution or original predecessor")
	}
	trace := new(referencePagedGroupWithdrawalTrace)
	tracedDeps := deps
	tracedDeps.PostgreSQL = referencePagedGroupWithdrawalTracePool(t, ctx, f.pool, trace)
	selected := bind(true, true, apply.ApplyAuthorization, tracedDeps)
	denied := []referencePagedGroupWithdrawalConsumer{
		bind(true, false, apply.ApplyAuthorization, deps), bind(false, true, apply.ApplyAuthorization, deps),
		bind(true, true, referenceDirectoryPolicy{}, deps),
	}
	assertDenied := func(want referencePagedGroupWithdrawalState) {
		t.Helper()
		for _, consumer := range denied {
			if result, err := consumer.ApplyPagedDiscoveredGroupWithdrawal(ctx, mapping.ProviderID, 1, 2); !errors.Is(err, sso.ErrForbidden) ||
				!reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || observe() != want {
				t.Fatal("unselected custody, ordinary inventory or inspection permission exposed or changed Group withdrawal", err)
			}
		}
	}
	assertDenied(before)
	trace.inventoryReads.Store(0)
	if result, err := selected.ApplyPagedDiscoveredGroupWithdrawal(ctx, mapping.ProviderID, 1, 1); !errors.Is(err, sso.ErrDirectoryReconciliation) ||
		!reflect.DeepEqual(result, sso.DirectoryApplyResult{}) || trace.inventoryReads.Load() != 1 || observe() != before {
		t.Fatal("the smaller initial page budget changed state before reaching the actual absent edge", err)
	}
	fault := new(completionCommitFault)
	faultDeps := deps
	faultDeps.PostgreSQL = referenceDiscoveredWithdrawalLostAdoptionPool(t, ctx, f.pool, fault)
	interrupted := bind(true, true, apply.ApplyAuthorization, faultDeps)
	fault.armed.Store(true)
	if partial, err := interrupted.ApplyPagedDiscoveredGroupWithdrawal(ctx, mapping.ProviderID, 1, 2); !fault.hit.Load() ||
		!errors.Is(err, sso.ErrDirectoryReconciliation) || !reflect.DeepEqual(partial, sso.DirectoryApplyResult{}) {
		t.Fatal("lose the actual durable original-adoption acknowledgment after discovering the second page", err)
	}
	held := observe()
	wantHeld := before
	wantHeld.generation.State, wantHeld.generation.Version = ssopg.DirectorySyncReconciling, before.generation.Version+1
	wantHeld.original, wantHeld.custodyEmpty = held.original, false
	if held != wantHeld || len(held.original) != 64 {
		t.Fatal("uncertain adoption changed a child, source, grant, User or original predecessor")
	}
	assertDenied(held)
	restarted := bind(true, true, apply.ApplyAuthorization, tracedDeps)
	trace.inventoryReads.Store(0)
	result, err := restarted.ApplyPagedDiscoveredGroupWithdrawal(ctx, mapping.ProviderID, 1, 1)
	if err != nil || len(result.ChildOutcomes) != 1 || result.Checkpoint == ([32]byte{}) || result.Checkpoint == predecessor || trace.inventoryReads.Load() != 0 {
		t.Fatal("fresh Reference graph did not recover its original before inventory reads under the smaller valid budget", err)
	}
	receipt := result.ChildOutcomes[0]
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding.CommandID == "" ||
		receipt.Binding.UserID != member.UserID || receipt.Binding.TenantID != mapping.TenantID ||
		receipt.Binding.ActorKind != authorization.SubjectServiceAccount || receipt.Binding.ActorID != referenceDirectorySCIMActor ||
		receipt.Binding.OperationID != sso.DirectoryTeamMembershipOperation().OperationID || receipt.Feature == nil || receipt.Feature.Operation != sso.DirectoryTeamMembershipOperation() {
		t.Fatal("the paged ordinary Group child lost its exact source-account attribution")
	}
	withdrawal, err := sso.NewDirectoryGroupMembershipDelta(receipt.Binding.CommandID, string(retained.Parent.Scope.GroupID), member.MemberID, sso.DirectoryMembershipRemove)
	if err != nil {
		t.Fatal(err)
	}
	batch := sso.DirectoryDeltaBatch{TenantID: mapping.TenantID, OrganizationID: mapping.OrganizationID, ProviderID: mapping.ProviderID,
		ConnectionID: mapping.ConnectionID, Generation: generation.Number, MappingVersion: mapping.MappingVersion,
		PredecessorCheckpoint: predecessor, Deltas: []sso.DirectoryDelta{withdrawal}}
	if checkpoint, err := result.NextCheckpoint(batch); err != nil || checkpoint != result.Checkpoint {
		t.Fatal("the successor did not bind the exact second-page Group original and predecessor", err)
	}
	after := observe()
	want := before
	want.generation.Checkpoint, want.generation.Version = result.Checkpoint, before.generation.Version+2
	want.generation.ReadCount++
	want.generation.AppliedCount++
	want.access.Source, want.access.Version = false, before.access.Version+1
	for i := range want.counts {
		want.counts[i]++
	}
	if after != want {
		t.Fatal("paged ordinary withdrawal changed independent access, role, source or User, retained settled input or repeated an effect")
	}
	if repeated, err := restarted.ApplyPagedDiscoveredGroupWithdrawal(ctx, mapping.ProviderID, 1, 2); !errors.Is(err, sso.ErrDirectoryReconciliation) ||
		!reflect.DeepEqual(repeated, sso.DirectoryApplyResult{}) || observe() != after {
		t.Fatal("the settled paged Group original was selected or counted again", err)
	}
}

type referencePagedGroupWithdrawalState struct {
	referenceDiscoveredGroupWithdrawalState
	control         organizationpg.DirectoryTeamMembershipObservation
	user            scimpg.DirectoryUserObservation
	roles, original string
}

const referencePagedGroupWithdrawalCustodySQL = `SELECT
 encode(sha256(convert_to(jsonb_build_array(
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.custom_roles r),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.role_bindings r)
 )::text,'UTF8')),'hex'), COALESCE(encode(sha256(pending_original),'hex'),'')
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`

type referencePagedGroupWithdrawalTrace struct{ inventoryReads atomic.Int64 }

func (trace *referencePagedGroupWithdrawalTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if strings.Contains(query.SQL, "LEFT JOIN page p ON true") && strings.Contains(query.SQL, "directory_team_member_sources") {
		trace.inventoryReads.Add(1)
	}
	return ctx
}

func (*referencePagedGroupWithdrawalTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func referencePagedGroupWithdrawalTracePool(t *testing.T, ctx context.Context, pool *database.Pool, trace *referencePagedGroupWithdrawalTrace) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 4,
		Configure: func(config *database.PoolConfig) error {
			config.ConnConfig.Tracer = trace
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := traced.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	return traced
}
