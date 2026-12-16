//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresDirectorySourcePassUsersThenGroups(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryMixedApply: true, directorySourcePassAdvance: true,
	})
}

// The shared HTTPS fixture supplies this binding after its real mixed source,
// local member, team, role and explicit mappings exist, but before any child.
// Start installs the selected Reference migration plan, binds the configuration,
// performs the first genuine browser Start after source setup. Status reads
// that generation through the same HTTPS
// operator. Neither callback may install source/frontier/receipt fixture rows.
type referenceDirectorySourcePassBinding struct {
	Start  func(context.Context, reference.DirectoryMixedApplyConfiguration) (*reference.DirectoryMixedApplyService, referenceDirectoryProjection)
	Status func(identity.CommandID) referenceDirectoryProjection
}

type referenceDirectorySourcePassScenario struct {
	Rebind  func(context.Context, reference.DirectoryMixedApplyConfiguration) *reference.DirectoryMixedApplyService
	Journey func(organizationTestHuman, referenceDirectorySourcePassBinding)
}

func bindReferenceDirectorySourcePassGraph(t *testing.T, ctx context.Context, selected reference.StoreConfiguration,
	deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig,
	apply reference.DirectoryMixedApplyConfiguration, install func(http.Handler),
	memberInventory, expectMigration bool) *reference.DirectoryMixedApplyService {
	t.Helper()
	if !apply.SourcePass || !apply.RetainPendingInput || (apply.Roles == nil && !memberInventory) || install == nil {
		t.Fatal("SourcePass browser graph requires its explicitly selected retained mapping")
	}
	admin, source := *selected.DirectorySync, *selected.DirectorySync.GroupSource
	source.Mixed = &reference.DirectoryMixedConfiguration{Apply: &apply}
	if memberInventory {
		source.Mixed.SourcePassGroupWithdrawalSchema = reference.DirectorySourcePassGroupWithdrawalValidate
	}
	if apply.Roles != nil {
		source.Roles = &reference.DirectoryGroupRoleConfiguration{Apply: &reference.DirectoryGroupRoleApplyConfiguration{
			Mapping: *apply.Roles, Authorization: apply.Authorization, ApplyAuthorization: referenceDirectoryPolicy{},
		}}
	}
	admin.GroupSource = &source
	selected.DirectorySync = &admin
	// Retain the incumbent HTTPDirectorySync selection: Start/Status must use
	// the genuine browser adapter, not an administrative native-service shortcut.
	var stores reference.StoreSet
	var err error
	if memberInventory {
		stores, err = reference.ComposeStoresWithDirectoryMemberInventory(selected, deps, reference.DirectoryMemberInventoryValidate)
	} else {
		stores, err = reference.ComposeStores(selected, deps)
	}
	if err != nil {
		t.Fatal("compose the selected SourcePass graph against its original primary", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error("close the selected SourcePass browser graph", err)
		}
	})
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"sso/postgres", "scim/postgres", "organization/postgres"})
	if (len(request.Plan.Steps) > 0) != expectMigration {
		t.Fatal("selected SourcePass failed to expose its native custody/frontier/epoch migration expansion")
	}
	if expectMigration {
		request.CommandID = commandIDForReference(t)
		request.IdempotencyKey = teamCRUDKey(t, "directory-source-pass-selected-history")
		if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
			t.Fatal("apply the selected SourcePass histories through their normal Reference owner", err)
		}
	}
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
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize the selected SourcePass graph without bypassing readiness", err)
	}
	server, err := reference.NewServer(serverConfig, deps, features)
	if err != nil {
		t.Fatal("rebind the real browser Start/Status adapter to the selected graph", err)
	}
	if readiness := server.Readiness(ctx); !readiness.Ready {
		t.Fatal("selected SourcePass browser graph is not ready", readiness.Failures)
	}
	worker, err := features.DirectoryMixedApply()
	if err != nil {
		t.Fatal("obtain the existing explicitly selected mixed service", err)
	}
	install(server.Handler())
	return worker
}

func proveReferenceDirectorySourcePassAdvanceJourney(t *testing.T, ctx context.Context, f liveStores,
	apply reference.DirectoryMixedApplyConfiguration,
	binding referenceDirectorySourcePassBinding) {
	t.Helper()
	if binding.Start == nil || binding.Status == nil || apply.Groups == nil || apply.Roles == nil || len(apply.Users.Members) != 3 {
		t.Fatal("selected passage requires the genuine mixed fixture and browser operator binding")
	}
	// Each actual source User was created active before Start freezes the epoch.
	// Two are source-only admissions and one remains a separate local member.
	apply.SourcePass, apply.RetainPendingInput = true, true
	worker, started := binding.Start(ctx, apply)
	if worker == nil || started.GenerationID == "" || started.Mode != "apply" ||
		started.Completion.Outcome != "committed" || started.Completion.CommandID != started.GenerationID {
		t.Fatal("Reference selected Start did not return the original committed generation")
	}
	initial := binding.Status(started.GenerationID)
	if initial.GenerationID != started.GenerationID || initial.Version != 1 || initial.State != "running" ||
		initial.Checkpoint == "" || initial.ReadCount != 0 || initial.AppliedCount != 0 || initial.RejectedCount != 0 {
		t.Fatal("Reference Status did not expose the original running predecessor")
	}
	type frontier struct {
		phase             string
		connection, epoch uint64
		until             time.Time
		cleared           bool
	}
	readFrontier := func() frontier {
		t.Helper()
		var got frontier
		if err := f.pool.Raw().QueryRow(ctx, `SELECT source_pass_phase,source_pass_connection_version::bigint,
 source_pass_epoch::bigint,source_pass_valid_until,
 pending_batch IS NULL AND pending_original IS NULL AND source_pass_pending_page IS NULL
 AND source_pass_prepared_marker IS NULL AND source_pass_prepared_original IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(started.GenerationID)).
			Scan(&got.phase, &got.connection, &got.epoch, &got.until, &got.cleared); err != nil {
			t.Fatal("read the actual selected Reference generation frontier", err)
		}
		return got
	}
	original := readFrontier()
	if original.phase != "users-start" || original.connection == 0 || original.epoch == 0 || !original.cleared || !time.Now().Before(original.until) {
		t.Fatal("Start did not atomically retain an unexpired before-first native source pass")
	}
	assertFrontier := func(want string) {
		t.Helper()
		got := readFrontier()
		if got.phase != want || got.connection != original.connection || got.epoch != original.epoch ||
			!got.until.Equal(original.until) || !got.cleared {
			t.Fatal("normal passage changed its source epoch/deadline or retained pending/prepared custody")
		}
	}
	assertReceipt := func(result ssopg.DirectorySourcePassAdvanceResult, before uint64) {
		t.Helper()
		r := result.Completion
		if r.Validate() != nil || r.Outcome != identity.CommitOutcomeCommitted || r.Feature == nil ||
			r.Feature.BeforeVersion != before || r.Feature.AfterVersion != before+1 || r.Binding.RecordID != string(started.GenerationID) ||
			r.Binding.OperationID != "identity.sso.directory-sync.advance-source-pass" ||
			r.Binding.ActorKind != authorization.SubjectServiceAccount || r.Binding.ActorID != referenceDirectorySCIMActor {
			t.Fatal("Reference passage did not return the exact native service-account Advance receipt")
		}
	}
	budget := scim.SnapshotBudget{Resources: 128, Bytes: 1 << 20}
	request := ssopg.DirectorySourcePassAdvanceRequest{GenerationID: started.GenerationID,
		ProviderID: sso.ProviderID(started.ProviderID), ExpectedVersion: initial.Version,
		UserBudget: budget, GroupBudget: budget, MaximumEdges: 50}
	users, err := worker.AdvanceSourcePassPage(ctx, request)
	if err != nil {
		t.Fatal("normal Reference passage did not settle the original mapped User page", err)
	}
	assertReceipt(users, initial.Version+1)
	userStatus := binding.Status(started.GenerationID)
	if userStatus.State != "running" || userStatus.Version != initial.Version+2 || userStatus.ReadCount != 2 ||
		userStatus.AppliedCount != 2 || userStatus.RejectedCount != 0 || userStatus.Checkpoint == initial.Checkpoint {
		t.Fatal("Reference Users passage did not count exactly its two genuine source-only admissions")
	}
	assertFrontier("groups-start")
	request.ExpectedVersion = userStatus.Version
	groups, err := worker.AdvanceSourcePassPage(ctx, request)
	if err != nil {
		t.Fatal("normal Reference passage did not settle the original mapped Group and role page", err)
	}
	assertReceipt(groups, userStatus.Version+1)
	groupStatus := binding.Status(started.GenerationID)
	if groupStatus.State != "running" || groupStatus.Version != userStatus.Version+2 || groupStatus.ReadCount != 4 ||
		groupStatus.AppliedCount != 4 || groupStatus.RejectedCount != 0 || groupStatus.Checkpoint == userStatus.Checkpoint {
		t.Fatal("Reference Groups passage did not count exactly its two original mapped effects")
	}
	assertFrontier("inventory-exhausted")
	// Native command results and protected effects, not projected counters alone,
	// establish that the normal worker used the existing owners exactly once.
	assertEffects := func() string {
		t.Helper()
		var users, groups, roles, userAudits, groupAudits, userEvents, groupEvents, roleEvents int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization.directory_membership_grants WHERE active),
 (SELECT count(*) FROM organization.directory_team_grants WHERE active),
 (SELECT count(*) FROM organization.directory_team_role_grants),
 (SELECT count(*) FROM audit.records WHERE action=$1 AND outcome=1),
 (SELECT count(*) FROM audit.records WHERE action=$2 AND outcome=1),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.membership_changed.v1'),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_membership_changed.v1'),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.directory_sync.team_role_changed.v1')`,
			sso.DirectoryUserAdmissionOperation().OperationID, sso.DirectoryTeamMembershipOperation().OperationID).
			Scan(&users, &groups, &roles, &userAudits, &groupAudits, &userEvents, &groupEvents, &roleEvents); err != nil ||
			users != 2 || groups != 2 || roles != 1 || userAudits != 2 || groupAudits != 2 || userEvents != 2 || groupEvents != 1 || roleEvents != 1 {
			t.Fatal("normal Reference passage omitted or duplicated native contributions, audits or lifecycle effects", err)
		}
		var state string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'generation',(SELECT to_jsonb(g) FROM sso_providers.directory_sync_generations g WHERE generation_id=$1),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM identity.commands c),
 'audits',(SELECT count(*) FROM audit.records), 'events',(SELECT count(*) FROM outbox_messages))::text`,
			string(started.GenerationID)).Scan(&state); err != nil {
			t.Fatal("capture native result custody and protected effects for exact replay", err)
		}
		return state
	}
	stable := assertEffects()
	replay, err := worker.AdvanceSourcePassPage(ctx, request)
	if err != nil || !reflect.DeepEqual(replay, groups) || binding.Status(started.GenerationID) != groupStatus || assertEffects() != stable {
		t.Fatal("exact Reference page retry changed the original native receipt, status or protected effects", err)
	}
	finished, err := worker.FinishSourcePass(ctx, started.GenerationID, request.ProviderID)
	if err != nil || finished.Completion.Validate() != nil || finished.Completion.Outcome != identity.CommitOutcomeCommitted ||
		finished.Completion.Binding.ActorID != referenceDirectorySCIMActor || finished.Generation.State != ssopg.DirectorySyncFinished ||
		finished.Generation.Version != groupStatus.Version+1 || finished.Generation.ReadCount != 4 || finished.Generation.AppliedCount != 4 {
		t.Fatal("normal Reference passage could not finish its original native inventory proof", err)
	}
	final := binding.Status(started.GenerationID)
	if final.State != "finished" || final.Version != finished.Generation.Version || final.Checkpoint != groupStatus.Checkpoint ||
		final.ReadCount != groupStatus.ReadCount || final.AppliedCount != groupStatus.AppliedCount || final.RejectedCount != groupStatus.RejectedCount {
		t.Fatal("Reference finish changed the original applied checkpoint or counts")
	}
	assertFrontier("inventory-exhausted")
	assertEffects()
}
