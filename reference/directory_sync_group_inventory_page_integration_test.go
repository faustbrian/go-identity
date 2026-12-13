//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresDirectoryGroupInventoryPages(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryGroupApply: true, directoryGroupPreview: true,
	})
}

func prepareReferenceDirectoryGroupPreviewBinding(t *testing.T, ctx context.Context, selected reference.StoreConfiguration,
	deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig) referenceDirectoryApplyBinding {
	t.Helper()
	admin := *selected.DirectorySync
	selected.DirectorySync = &admin
	selected.HTTPDirectorySync = nil
	selected.Migrations = &reference.MigrationApplyPolicy{TenantID: "deployment", ActorID: "operator", LookupKey: [32]byte{8},
		LockTimeout: time.Second, CleanupTimeout: time.Second}
	admin.GroupPreview = reference.DirectoryGroupPreviewExpand
	stores, err := reference.ComposeStores(selected, deps)
	if err != nil {
		t.Fatal("compose the migration-only Group preview source", err)
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(bounded); err != nil {
			t.Error("close the Group preview migration fixture", err)
		}
	})

	expansion := applyRequest(t, ctx, stores, []reference.ModuleID{"scim/postgres"})
	if len(expansion.Plan.Steps) != 1 || expansion.Plan.Steps[0].Owner != "scim/postgres" || expansion.Plan.Steps[0].FromVersion != 3 || expansion.Plan.Steps[0].ToVersion != 4 {
		t.Fatal("Group preview must reuse exactly the original native SCIM epoch expansion")
	}
	expansion.CommandID, expansion.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "directory-group-preview-epoch-expand")
	applied, err := stores.ReferenceMigrationApply(ctx, expansion)
	if err != nil || applied.Result.State() != reference.MigrationApplied || applied.Result.CommandID() != expansion.CommandID || applied.Result.Digest() != expansion.Plan.Digest {
		t.Fatal("apply the genuine Group-preview epoch step", err)
	}
	validated := admin
	validated.GroupPreview = reference.DirectoryGroupPreviewValidate
	selected.DirectorySync = &validated
	return func(ctx context.Context, apply reference.DirectoryGroupApplyConfiguration) *reference.DirectoryGroupApplyService {
		return bindReferenceDirectoryGroupGraph(t, ctx, selected, deps, configs, apply)
	}
}

// The caller supplies its current complete-inventory result and a binding that
// explicitly selects the validated Group source-epoch profile. The ordinary
// worker remains unselected, even when it may inspect the complete inventory.
func proveReferenceDirectoryGroupInventoryPage(t *testing.T, ctx context.Context, f liveStores,
	source referenceDirectorySCIMSource, mapping scimorganization.DirectoryMappingConfig,
	generation referenceDirectoryProjection, checkpoint [32]byte,
	want []ssopg.DirectoryGroupInventoryDriftEntry, ordinary *reference.DirectoryGroupApplyService,
	bindPreview referenceDirectoryApplyBinding, status func() referenceDirectoryProjection,
) {
	t.Helper()
	if len(want) != 1 || want[0].Disposition != ssopg.DirectoryGroupInventoryMapped {
		t.Fatal("durable Group witness requires the real direct mapped edge from complete inventory")
	}
	request := ssopg.DirectoryGroupInventoryDriftRequest{
		GenerationID: generation.GenerationID, ProviderID: sso.ProviderID(generation.ProviderID), MappingVersion: generation.MappingVersion,
		PredecessorCheckpoint: checkpoint,
		GroupBudget:           scim.SnapshotBudget{Resources: 1, Bytes: source.config.Limits.SnapshotBytes},
		UserBudget:            scim.SnapshotBudget{Resources: 1, Bytes: source.config.Limits.SnapshotBytes}, MaximumEdges: 1,
	}
	budget := ssopg.DirectoryGroupInventoryDriftPageBudget{
		GroupBudget: request.GroupBudget, UserBudget: request.UserBudget, MaximumEdges: request.MaximumEdges,
	}
	type previewState struct {
		generation referenceDirectoryProjection
		grants     string
		counts     [5]int64
	}
	observeState := func() previewState {
		t.Helper()
		state := previewState{generation: status()}
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 COALESCE((SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id,team_id,user_id)::text
  FROM organization.directory_team_grants g WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3),'[]'),
 (SELECT count(*) FROM organization.directory_team_grants),
 (SELECT count(*) FROM audit.records),
 (SELECT count(*) FROM outbox_messages),
 (SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM identity.identity_command_id_claims)`,
			source.config.Scope.TenantID, source.config.Scope.OrganizationID, source.config.Scope.ProviderID).
			Scan(&state.grants, &state.counts[0], &state.counts[1], &state.counts[2], &state.counts[3], &state.counts[4]); err != nil {
			t.Fatal("observe exact Group attribution, generation and protected effects around durable preview", err)
		}
		return state
	}
	before := observeState()
	original, err := source.groups.ObserveDirectorySource(ctx, source.config.Scope)
	if err != nil {
		t.Fatal("observe the genuine original Group source", err)
	}
	groups, err := source.groups.ReadDirectoryGroupInventory(ctx, original,
		scim.SnapshotBudget{Resources: 3, Bytes: source.config.Limits.SnapshotBytes})
	if err != nil || !groups.Complete || len(groups.Groups) != 3 {
		t.Fatal("durable preview requires the real direct, empty and nested Groups", err)
	}
	users, err := source.groups.ReadDirectoryUserInventory(ctx, original, request.UserBudget)
	if err != nil || !users.Complete || len(users.Users) != 1 || users.Users[0].State != scimpostgres.DirectoryMembershipUserActive {
		t.Fatal("durable preview requires the genuine complete bounded active-User lookup", err)
	}
	if page, err := ordinary.ObserveInventoryDriftPage(ctx, request); err == nil || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("ordinary complete-inventory worker disclosed an unselected Group page", err)
	}
	if custody, err := ordinary.RetainInventoryDriftPages(ctx); err == nil || custody != nil {
		t.Fatal("ordinary worker exposed unselected durable Group custody", err)
	}
	bind := func(policy ssopg.DirectorySyncGroupAuthorization) *reference.DirectoryGroupApplyService {
		t.Helper()
		return bindPreview(ctx, reference.DirectoryGroupApplyConfiguration{
			Mapping: mapping, Authorization: referenceDirectoryPolicy{}, ApplyAuthorization: policy,
		})
	}
	denied := bind(referenceDirectoryPolicy{})
	if page, err := denied.ObserveInventoryDriftPage(ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("target-known Group permission disclosed an inventory preview page", err)
	}
	selected := bind(referenceDirectoryGroupInventoryPolicy{})
	first, err := selected.ObserveInventoryDriftPage(ctx, request)
	if err != nil || first.Complete || first.Epoch == (scimpostgres.DirectorySourceEpoch{}) || first.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{}) {
		t.Fatal("one-Group bound did not issue genuine native preview continuation", err)
	}
	issuer, err := selected.RetainInventoryDriftPages(ctx)
	if err != nil || issuer == nil {
		t.Fatal("explicit validated Group graph did not expose separate retained preview custody", err)
	}
	retained, err := issuer.SealCursor(ctx, first.Next)
	if err != nil || len(retained) == 0 {
		t.Fatal("seal the actual native Group successor without renewing its authority", err)
	}
	defer func() { clear(retained) }()
	for _, private := range []string{want[0].GroupID, want[0].MemberResourceID, string(want[0].TeamID), source.bearer.Token()} {
		if private != "" && bytes.Contains(retained, []byte(private)) {
			t.Fatal("retained Group custody exposed source identity, target or bearer")
		}
	}
	if page, err := denied.ContinueInventoryDriftPage(ctx, first.Next, budget); err == nil || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("another service used an in-process Group cursor", err)
	}
	deniedCustody, err := denied.RetainInventoryDriftPages(ctx)
	if err != nil || deniedCustody == nil {
		t.Fatal("construct the selected but currently unauthorized retained preview owner", err)
	}
	if page, err := deniedCustody.Continue(ctx, retained, budget); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("retained Group custody replaced current independent inventory permission", err)
	}
	reconstructed := bind(referenceDirectoryGroupInventoryPolicy{})
	if page, err := reconstructed.ContinueInventoryDriftPage(ctx, first.Next, budget); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("a fresh worker adopted another worker's in-process Group cursor", err)
	}
	receiver, err := reconstructed.RetainInventoryDriftPages(ctx)
	if err != nil || receiver == nil {
		t.Fatal("reconstruct separate retained Group custody on the same real source", err)
	}
	entries := append([]ssopg.DirectoryGroupInventoryDriftEntry(nil), first.Memberships...)
	page := first
	for pageNumber := 1; !page.Complete; pageNumber++ {
		if pageNumber > 3 {
			t.Fatal("three-Group traversal did not finish within its three successors")
		}
		next, err := receiver.Continue(ctx, retained, budget)
		if err != nil || next.Epoch != first.Epoch || (!next.Complete && next.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{})) {
			t.Fatal("retained Group continuation lost its original epoch or usable successor", err)
		}
		replay, err := receiver.Continue(ctx, retained, budget)
		if err != nil || replay.Epoch != next.Epoch || replay.Complete != next.Complete ||
			!reflect.DeepEqual(replay.Memberships, next.Memberships) ||
			(replay.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{})) != (next.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{})) {
			t.Fatal("retained Group replay consumed or changed the same successor", err)
		}
		entries = append(entries, next.Memberships...)
		page = next
		if !page.Complete {
			continuation, err := receiver.SealCursor(ctx, page.Next)
			if err != nil || len(continuation) == 0 {
				t.Fatal("retain the genuine following Group successor", err)
			}
			clear(retained)
			retained = continuation
		}
	}
	if page.Next != (ssopg.DirectoryGroupInventoryDriftPageCursor{}) || !reflect.DeepEqual(entries, want) {
		t.Fatal("durable traversal changed the exact direct-edge drift candidate or flattened nested Groups")
	}
	if after := observeState(); after != before {
		t.Fatal("Group paging, retention, recovery or denial changed a native effect, attribution or generation checkpoint")
	}
	finalGroups, groupErr := source.groups.ReadDirectoryGroupInventory(ctx, original,
		scim.SnapshotBudget{Resources: 3, Bytes: source.config.Limits.SnapshotBytes})
	finalUsers, userErr := source.groups.ReadDirectoryUserInventory(ctx, original, request.UserBudget)
	if groupErr != nil || userErr != nil || !reflect.DeepEqual(finalGroups, groups) || !reflect.DeepEqual(finalUsers, users) {
		t.Fatal("durable preview changed the actual retained native Group or User source", groupErr, userErr)
	}
}
