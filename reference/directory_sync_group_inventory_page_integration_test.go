//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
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

func TestReferencePostgresDirectoryGroupTargetedInventoryPages(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryGroupApply: true, directoryGroupPreview: true,
		directoryGroupTargetedPreview: true,
	})
}

type referenceDirectoryTargetedPreviewPolicy struct {
	denied bool
}

func (p *referenceDirectoryTargetedPreviewPolicy) ObserveDirectoryGroupAuthorization(ctx context.Context, d authorization.DecisionContext, version uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	if p.denied {
		return ssopg.ProviderUpdateAuthorizationEvidence{}, sso.ErrForbidden
	}
	return (referenceDirectoryGroupInventoryPolicy{}).ObserveDirectoryGroupAuthorization(ctx, d, version)
}

func proveReferenceDirectoryGroupTargetedPreview(t *testing.T, ctx context.Context, f liveStores,
	source referenceDirectorySCIMSource, selected reference.StoreConfiguration, deps reference.ReferenceDependencies,
	client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, bind referenceDirectoryApplyBinding,
) {
	t.Helper()
	if bind == nil || len(cookies) != 1 {
		t.Fatal("targeted proof requires the existing validated Group graph and genuine browser")
	}
	unrelated, err := source.native.Execute(ctx, scim.Request{Operation: scim.UserCreate, Credential: source.bearer,
		ContentType: "application/scim+json", IdempotencyKey: "reference-targeted-unreferenced-user",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ReferenceUnreferencedPreviewUser","active":true}`)})
	if err != nil {
		t.Fatal("create the second genuine retained native User outside preview", err)
	}
	unrelatedID := referenceDirectorySCIMResourceID(t, unrelated, http.StatusCreated)
	call := func(method, path, body string) referenceDirectoryProjection {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		r.AddCookie(cookies[0])
		if method == http.MethodPost {
			r.Header.Set("Origin", origin)
			r.Header.Set("X-CSRF-Token", csrf)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Idempotency-Key", "reference-targeted-preview-generation")
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("use existing directory administration on the genuine Reference graph", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		var projection referenceDirectoryProjection
		if response.StatusCode != http.StatusOK || readErr != nil || closeErr != nil || len(wire) > 16384 || json.Unmarshal(wire, &projection) != nil || projection.GenerationID == "" {
			t.Fatal("existing directory API did not return the exact bounded generation", response.StatusCode, readErr, closeErr)
		}
		return projection
	}
	generation := call(http.MethodPost, "/v1/sso/directory-sync-start", `{"providerID":"reference-directory-provider","providerVersion":3,"mappingVersion":2,"mode":"apply"}`)
	status := func() referenceDirectoryProjection {
		return call(http.MethodGet, "/v1/sso/directory-sync-status?generationID="+string(generation.GenerationID), "")
	}
	running := status()
	checkpoint, err := base64.RawURLEncoding.DecodeString(running.Checkpoint)
	if err != nil || len(checkpoint) != 32 || running.State != "running" || generation.ProviderID != source.config.Scope.ProviderID || generation.MappingVersion == 0 {
		t.Fatal("targeted proof requires a genuine fresh running generation", err)
	}
	var groupID, userID, teamID string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT group_id,user_id,team_id FROM organization.directory_team_grants
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, source.config.Scope.TenantID,
		source.config.Scope.OrganizationID, source.config.Scope.ProviderID, source.config.Scope.ConnectionID).Scan(&groupID, &userID, &teamID); err != nil {
		t.Fatal("read the exact genuine source attribution established by ordinary Apply", err)
	}
	mapping := scimorganization.DirectoryMappingConfig{TenantID: source.config.Scope.TenantID, OrganizationID: source.config.Scope.OrganizationID,
		ProviderID: sso.ProviderID(source.config.Scope.ProviderID), ConnectionID: source.config.Scope.ConnectionID, MappingVersion: generation.MappingVersion,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: groupID, TeamID: organization.ID(teamID)}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: userID, UserID: identity.UserID(userID)}},
	}
	apply := reference.DirectoryGroupApplyConfiguration{Mapping: mapping, Authorization: referenceDirectoryPolicy{}, ApplyAuthorization: referenceDirectoryGroupInventoryPolicy{}, TargetedUserPreview: true}
	for _, phase := range []reference.DirectoryGroupPreviewSchema{0, reference.DirectoryGroupPreviewExpand} {
		config := selected
		admin, native := *config.DirectorySync, *config.DirectorySync.GroupSource
		native.Apply, admin.GroupPreview = &apply, phase
		admin.GroupSource, config.DirectorySync = &native, &admin
		if stores, err := reference.ComposeStores(config, deps); !errors.As(err, new(identity.InvalidInputError)) {
			if err == nil {
				_ = stores.Close(ctx)
			}
			t.Fatal("targeted User selection composed without validated Group-preview selection", err)
		}
	}
	original, err := source.groups.ObserveDirectorySource(ctx, source.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	fullBudget := scim.SnapshotBudget{Resources: 3, Bytes: source.config.Limits.SnapshotBytes}
	groups, err := source.groups.ReadDirectoryGroupInventory(ctx, original, fullBudget)
	if err != nil || !groups.Complete || len(groups.Groups) != 3 {
		t.Fatal("retain the original genuine direct, empty and nested Groups", err)
	}
	users, err := source.groups.ReadDirectoryUserInventory(ctx, original, fullBudget)
	if err != nil || !users.Complete || len(users.Users) != 2 || unrelatedID == userID {
		t.Fatal("targeted topology must retain two distinct genuine native Users", err)
	}
	var want ssopg.DirectoryGroupInventoryDriftEntry
	for _, group := range groups.Groups {
		if group.ResourceID == groupID {
			want = ssopg.DirectoryGroupInventoryDriftEntry{GroupID: groupID, GroupRevision: group.Revision, GroupGeneration: group.Generation, GroupCommandID: group.CommandID,
				MemberResourceID: userID, TeamID: organization.ID(teamID), Disposition: ssopg.DirectoryGroupInventoryMapped,
				Drift: scimorganization.DirectoryMembershipDrift{Kind: scimorganization.DirectoryMembershipDriftInSync}}
		}
	}
	for _, user := range users.Users {
		if user.ResourceID == userID {
			want.User = user
		}
	}
	if want.User.State != scimpostgres.DirectoryMembershipUserActive || want.User.UserID != identity.UserID(userID) || want.GroupRevision == "" {
		t.Fatal("expected attribution must use exact native metadata and persisted local identity")
	}
	type previewState struct {
		generation referenceDirectoryProjection
		grants     string
		counts     [5]int64
	}
	observeState := func() previewState {
		t.Helper()
		out := previewState{generation: status()}
		if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE((SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id,team_id,user_id)::text FROM organization.directory_team_grants g),'[]'),
 (SELECT count(*) FROM organization.directory_team_grants), (SELECT count(*) FROM audit.records),
 (SELECT count(*) FROM outbox_messages), (SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM identity.identity_command_id_claims)`).Scan(&out.grants, &out.counts[0], &out.counts[1], &out.counts[2], &out.counts[3], &out.counts[4]); err != nil {
			t.Fatal("read exact preview-protected state", err)
		}
		return out
	}
	before := observeState()
	request := ssopg.DirectoryGroupInventoryDriftRequest{GenerationID: generation.GenerationID, ProviderID: sso.ProviderID(generation.ProviderID), MappingVersion: generation.MappingVersion,
		PredecessorCheckpoint: [32]byte(checkpoint), GroupBudget: scim.SnapshotBudget{Resources: 1, Bytes: fullBudget.Bytes}, UserBudget: scim.SnapshotBudget{Resources: 1, Bytes: fullBudget.Bytes}, MaximumEdges: 1}
	budget := ssopg.DirectoryGroupInventoryDriftPageBudget{GroupBudget: request.GroupBudget, UserBudget: request.UserBudget, MaximumEdges: request.MaximumEdges}
	legacyApply := apply
	legacyApply.TargetedUserPreview = false
	legacy := bind(ctx, legacyApply)
	if page, err := legacy.ObserveInventoryDriftPage(ctx, request); err != nil || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("default-off Reference graph no longer requires the whole User inventory", err)
	}
	selectedWorker := bind(ctx, apply)
	first, err := selectedWorker.ObserveInventoryDriftPage(ctx, request)
	if err != nil || first.Epoch.Revision == 0 || first.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{}) {
		t.Fatal("targeted Reference graph did not issue a bounded exact native page", err)
	}
	issuer, err := selectedWorker.RetainInventoryDriftPages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := issuer.SealCursor(ctx, first.Next)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(retained)
	policy := &referenceDirectoryTargetedPreviewPolicy{}
	rebuiltApply := apply
	rebuiltApply.ApplyAuthorization = policy
	rebuilt := bind(ctx, rebuiltApply)
	receiver, err := rebuilt.RetainInventoryDriftPages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if page, err := rebuilt.ContinueInventoryDriftPage(ctx, first.Next, budget); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("rebuilt Reference graph adopted another graph's in-process cursor", err)
	}
	entries := append([]ssopg.DirectoryGroupInventoryDriftEntry(nil), first.Memberships...)
	ordinary := first
	wire := append([]byte(nil), retained...)
	defer func() { clear(wire) }()
	for pageNumber := 0; !ordinary.Complete; pageNumber++ {
		if pageNumber > 2 {
			t.Fatal("three-Group targeted traversal did not exhaust")
		}
		next, err := selectedWorker.ContinueInventoryDriftPage(ctx, ordinary.Next, budget)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := receiver.Continue(ctx, wire, budget)
		if err != nil || restored.Epoch != first.Epoch || restored.Complete != next.Complete || !reflect.DeepEqual(restored.Memberships, next.Memberships) || (restored.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{})) != (next.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{})) {
			t.Fatal("rebuilt graph's sealed continuation changed native selection, epoch or attribution", err)
		}
		entries = append(entries, restored.Memberships...)
		ordinary = next
		if !restored.Complete {
			following, err := receiver.SealCursor(ctx, restored.Next)
			if err != nil {
				t.Fatal(err)
			}
			clear(wire)
			wire = following
		}
	}
	if !reflect.DeepEqual(entries, []ssopg.DirectoryGroupInventoryDriftEntry{want}) {
		t.Fatal("targeted graph selected the unrelated User, flattened a nested Group, or changed the exact native result")
	}
	legacyRequest := request
	legacyRequest.UserBudget.Resources = 2
	legacyFirst, err := legacy.ObserveInventoryDriftPage(ctx, legacyRequest)
	if err != nil || legacyFirst.Next == (ssopg.DirectoryGroupInventoryDriftPageCursor{}) {
		t.Fatal("legacy profile lost its genuine complete bounded control", err)
	}
	legacyOwner, err := legacy.RetainInventoryDriftPages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacyWire, err := legacyOwner.SealCursor(ctx, legacyFirst.Next)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(legacyWire)
	legacyBudget := budget
	legacyBudget.UserBudget.Resources = 2
	if page, err := receiver.Continue(ctx, legacyWire, budget); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("targeted Reference graph accepted legacy custody", err)
	}
	if page, err := legacyOwner.Continue(ctx, retained, legacyBudget); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("legacy Reference graph accepted targeted custody", err)
	}
	policy.denied = true
	if page, err := receiver.Continue(ctx, retained, budget); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("restored targeted custody replaced current inspection permission", err)
	}
	policy.denied = false
	if after := observeState(); after != before {
		t.Fatal("targeted generation, continuation, retention or denial changed exact protected state")
	}
	finalGroups, groupErr := source.groups.ReadDirectoryGroupInventory(ctx, original, fullBudget)
	finalUsers, userErr := source.groups.ReadDirectoryUserInventory(ctx, original, fullBudget)
	if groupErr != nil || userErr != nil || !reflect.DeepEqual(finalGroups, groups) || !reflect.DeepEqual(finalUsers, users) {
		t.Fatal("targeted Reference preview changed retained native source records", groupErr, userErr)
	}
	if _, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupCreate, Credential: source.bearer, ContentType: "application/scim+json",
		IdempotencyKey: "reference-targeted-later-empty-group", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Later empty Group","members":[]}`)}); err != nil {
		t.Fatal("advance the real native epoch through a separate ordinary source command", err)
	}
	changedSource := observeState()
	if page, err := receiver.Continue(ctx, retained, budget); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(page, ssopg.DirectoryGroupInventoryDriftPage{}) {
		t.Fatal("rebuilt targeted graph renewed a retained original after its source epoch changed", err)
	}
	if observeState() != changedSource {
		t.Fatal("denied stale-epoch continuation changed protected state")
	}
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
