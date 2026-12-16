//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strconv"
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

func TestReferencePostgresDirectoryRetainedSourcePassWithdrawal(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryGroupApply: true, directorySourcePassRetainedWithdrawal: true,
	})
}

type referenceDirectorySelectedWithdrawalPolicy struct {
	referenceDirectoryPolicy
	scope      scim.Scope
	mapping    uint64
	generation identity.CommandID
}

func (p *referenceDirectorySelectedWithdrawalPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	switch d.Request.Action {
	case "identity.sso.directory-sync.advance-source-pass", "identity.sso.directory-sync.finish-source-pass",
		"identity.sso.directory-sync-inspect-retained-member-inventory-drift":
	default:
		return p.referenceDirectoryPolicy.Decide(ctx, d)
	}
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	out := authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}
	r := d.Request.Resource
	if d.PolicyRevision != 9 || d.Request.Tenant != authorization.TenantID(p.scope.TenantID) ||
		d.Request.Subject.Kind != authorization.SubjectServiceAccount || d.Request.Subject.ID != referenceDirectorySCIMActor ||
		p.generation == "" || r.ID != authorization.ResourceID(p.generation) {
		return out, nil
	}
	if d.Request.Action == "identity.sso.directory-sync-inspect-retained-member-inventory-drift" {
		expected := authorization.Attributes{
			"sso.organization":    authorization.StringValue(string(p.scope.OrganizationID)),
			"sso.provider":        authorization.StringValue(p.scope.ProviderID),
			"sso.connection":      authorization.StringValue(p.scope.ConnectionID),
			"sso.mapping-version": authorization.StringValue(strconv.FormatUint(p.mapping, 10)),
		}
		if r.Type == "sso.directory-generation" && reflect.DeepEqual(r.Attributes, expected) {
			out.Outcome = authorization.Allow
		}
	} else if matchesReferenceDirectorySourcePassCoordinates(r, string(p.scope.OrganizationID), p.scope.ProviderID, p.scope.ConnectionID) {
		out.Outcome = authorization.Allow
	}
	return out, nil
}

func (p *referenceDirectorySelectedWithdrawalPolicy) ObserveDirectoryGroupAuthorization(ctx context.Context, d authorization.DecisionContext, version uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	decision, err := p.Decide(ctx, d)
	return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: decision, ActorAuthorizationVersion: version,
		ValidUntil: d.Request.Environment.Time.Add(15 * time.Second)}, err
}

func proveReferenceDirectoryRetainedSourcePassHTTPS(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig,
	client *http.Client, base, origin string, owner organizationTestHuman, csrf string, fixture referenceDirectorySourcePassRetainedWithdrawalFixture,
	install func(http.Handler)) {
	t.Helper()
	scope := *c.DirectorySync
	native := fixture.source.config.Scope
	scope.ConnectionID, scope.OrganizationID = native.ConnectionID, string(native.OrganizationID)
	scope.RequireSCIMSourceForStart, scope.ManagedSCIMStartSource = false, nil
	scope.GroupSource = &reference.DirectoryGroupSourceConfiguration{SCIM: fixture.source.config, MaximumMembers: scim.DefaultGroupMembers}
	c.DirectorySync = &scope
	if c.HTTPDirectorySync == nil {
		t.Fatal("selected retained source pass needs the original authenticated HTTPS adapter")
	}
	policy := &referenceDirectorySelectedWithdrawalPolicy{scope: native, mapping: fixture.historical.MappingVersion}
	installReferenceDirectoryRetainedPassHistory(t, ctx, f, c, deps, configs)
	rebind := func(ctx context.Context, apply reference.DirectoryMixedApplyConfiguration) *reference.DirectoryMixedApplyService {
		apply.Authorization, apply.ApplyAuthorization = policy, policy
		return bindReferenceDirectorySourcePassGraph(t, ctx, c, deps, configs, serverConfig, apply, install, true, false)
	}
	call := referenceDirectoryHTTPSCaller(t, ctx, client, base, origin, owner, csrf)
	binding := referenceDirectorySourcePassBinding{
		Start: func(ctx context.Context, apply reference.DirectoryMixedApplyConfiguration) (*reference.DirectoryMixedApplyService, referenceDirectoryProjection) {
			worker := rebind(ctx, apply)
			body, err := json.Marshal(struct {
				ProviderID      sso.ProviderID `json:"providerID"`
				ProviderVersion uint64         `json:"providerVersion"`
				MappingVersion  uint64         `json:"mappingVersion"`
				Mode            string         `json:"mode"`
			}{fixture.historical.Provider, fixture.historical.ProviderVersion, fixture.historical.MappingVersion, "apply"})
			if err != nil {
				t.Fatal(err)
			}
			started := decodeReferenceDirectoryProjection(t, call(http.MethodPost, "/v1/sso/directory-sync-start", string(body),
				"reference-directory-retained-source-pass-start", true, http.StatusOK))
			policy.generation = started.GenerationID
			return worker, started
		},
		Status: func(id identity.CommandID) referenceDirectoryProjection {
			return decodeReferenceDirectoryProjection(t,
				call(http.MethodGet, "/v1/sso/directory-sync-status?generationID="+string(id), "", "", true, http.StatusOK))
		},
	}
	proveReferenceDirectoryRetainedSourcePassJourney(t, ctx, f, fixture, binding, rebind)
}

func installReferenceDirectoryRetainedPassHistory(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig) {
	t.Helper()
	scope, source := *c.DirectorySync, *c.DirectorySync.GroupSource
	scope.GroupSource, c.DirectorySync, c.HTTPDirectorySync = &source, &scope, nil
	for _, step := range []struct {
		phase     reference.DirectorySourcePassGroupWithdrawalSchema
		version   uint64
		validated bool
	}{
		{reference.DirectorySourcePassGroupWithdrawalExpand, 4, false},
		{reference.DirectorySourcePassGroupWithdrawalValidate, 5, true},
	} {
		source.Mixed = &reference.DirectoryMixedConfiguration{SourcePassGroupWithdrawalSchema: step.phase}
		stores, err := reference.ComposeStoresWithDirectoryMemberInventory(c, deps, reference.DirectoryMemberInventoryValidate)
		if err != nil {
			t.Fatal("compose migration-only retained source pass", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := stores.Close(cleanup); err != nil {
				t.Error(err)
			}
		})
		request := applyRequest(t, ctx, stores, []reference.ModuleID{"sso/postgres", "scim/postgres", "organization/postgres"})
		var phasePlanned bool
		for _, migration := range request.Plan.Steps {
			if migration.Owner == "sso/postgres" && migration.ToVersion == step.version {
				phasePlanned = true
			}
		}
		if !phasePlanned || step.validated && len(request.Plan.Steps) != 1 {
			t.Fatal("expected the separately selected native withdrawal migration")
		}
		request.CommandID, request.IdempotencyKey = commandIDForReference(t), teamCRUDKey(t, "directory-retained-pass-"+strconv.FormatUint(step.version, 10))
		if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
			t.Fatal("commit native withdrawal history through the Reference migration owner", err)
		}
		var validated bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint
 WHERE conrelid=to_regclass('sso_providers.directory_sync_generations') AND conname='sso_directory_source_pass_frontier_shape'
 AND position('retained-groups-start' IN pg_catalog.pg_get_constraintdef(oid))>0`).Scan(&validated); err != nil || validated != step.validated {
			t.Fatal("new native constraint did not reach the selected, separately committed phase", err)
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
		if err := features.Initialize(ctx); step.validated && err != nil || !step.validated && !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("withdrawal expansion must not initialize; validated history may initialize without enabling a worker", err)
		}
		if worker, err := features.DirectoryMixedApply(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("retained withdrawal schema alone exposed a worker", err)
		}
	}
}

// The original member-inventory journey supplies its genuine ordinary grant,
// source, local member and browser owner. No source-pass profile is selected
// here: its public supplier dependency and Reference binding are separate work.
type referenceDirectorySourcePassRetainedWithdrawalFixture struct {
	apply         reference.DirectoryMixedApplyConfiguration
	historical    ssopg.DirectorySyncGeneration
	control       organizationpg.DirectoryTeamMemberInventoryEntry
	withdrawn     organizationpg.DirectoryTeamMemberInventoryEntry
	activeUser    scimpg.DirectoryUserObservation
	localAccess   organizationpg.DirectoryTeamMembershipObservation
	source        referenceDirectorySCIMSource
	organizations *organizationpg.Repository
}

func prepareReferenceDirectorySourcePassRetainedWithdrawal(t *testing.T, ctx context.Context,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig,
	source referenceDirectorySCIMSource, mapping scimorganization.DirectoryMappingConfig,
	generation ssopg.DirectorySyncGeneration, predecessor [32]byte,
	retained organizationpg.DirectoryTeamMemberInventoryEntry, organizations *organizationpg.Repository,
	admin *ssopg.DirectorySyncService) referenceDirectorySourcePassRetainedWithdrawalFixture {
	t.Helper()
	if len(mapping.Groups) != 1 || len(mapping.Members) != 1 || !retained.Parent.Active ||
		retained.Parent.RetainedGrantVersion != 0 || retained.Source.Scope != retained.Parent.Scope ||
		retained.Source.MemberResourceID != organization.ID(mapping.Members[0].MemberID) ||
		retained.Parent.Scope.UserID != mapping.Members[0].UserID {
		t.Fatal("retained passage requires the genuine ordinary member-inventory fixture")
	}
	member, team := mapping.Members[0], retained.Parent.Scope.TeamID
	presentBody, err := json.Marshal(map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Retained passage ordinary source",
		"members":     []map[string]string{{"type": "User", "value": member.MemberID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupCreate,
		Credential: source.bearer, ContentType: "application/scim+json", Body: presentBody,
		IdempotencyKey: "reference-source-pass-retained-sibling"})
	if err != nil {
		t.Fatal("create the second real ordinary direct edge through SCIM", err)
	}
	siblingID := referenceDirectorySCIMResourceID(t, sibling, http.StatusCreated)
	mapping.Groups = append(append([]scimorganization.DirectoryGroupTeamMapping(nil), mapping.Groups...),
		scimorganization.DirectoryGroupTeamMapping{GroupID: siblingID, TeamID: team})

	selected, directory := c, *c.DirectorySync
	directory.ConnectionID = mapping.ConnectionID
	directory.RequireSCIMSourceForStart, directory.ManagedSCIMStartSource = false, nil
	directory.GroupSource = &reference.DirectoryGroupSourceConfiguration{SCIM: source.config,
		MaximumMembers: scim.DefaultGroupMembers}
	selected.DirectorySync = &directory
	ordinary := bindReferenceRetainedWithdrawalOrdinaryGraph(t, ctx, selected, deps, configs,
		reference.DirectoryGroupApplyConfiguration{Mapping: mapping,
			Authorization: referenceDirectoryPolicy{}, ApplyAuthorization: referenceDirectoryPolicy{}})
	delta, err := sso.NewDirectoryGroupMembershipDelta(commandIDForReference(t), siblingID, member.MemberID, sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := ordinary.Apply(ctx, ssopg.DirectoryGroupApplyRequest{GenerationID: generation.ID,
		ProviderID: generation.Provider, MappingVersion: generation.MappingVersion,
		PredecessorCheckpoint: predecessor, Deltas: []sso.DirectoryDelta{delta}})
	if err != nil || len(admitted.ChildOutcomes) != 1 || admitted.Checkpoint == predecessor ||
		admitted.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted ||
		admitted.ChildOutcomes[0].Binding.UserID != member.UserID ||
		admitted.ChildOutcomes[0].Binding.ActorID != referenceDirectorySCIMActor {
		t.Fatal("ordinary Reference Apply did not establish the second attributed contribution", err)
	}
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: mapping.TenantID,
		OrganizationID: mapping.OrganizationID, ProviderID: organization.ID(mapping.ProviderID),
		ConnectionID: organization.ID(mapping.ConnectionID), SourceGeneration: generation.ProviderVersion,
		MappingVersion: mapping.MappingVersion}
	first, err := organizations.ObserveDirectoryTeamMemberInventoryPage(ctx, scope,
		organizationpg.DirectoryTeamMemberInventoryCursor{}, 1)
	if err != nil || len(first.Entries) != 1 || !first.More || first.Next == (organizationpg.DirectoryTeamMemberInventoryCursor{}) {
		t.Fatal("two ordinary contributions must have a genuine bounded continuation", err)
	}
	second, err := organizations.ObserveDirectoryTeamMemberInventoryPage(ctx, scope, first.Next, 1)
	if err != nil || len(second.Entries) != 1 || second.More || second.Next != (organizationpg.DirectoryTeamMemberInventoryCursor{}) ||
		second.Entries[0].Parent.Scope == first.Entries[0].Parent.Scope {
		t.Fatal("second ordinary contribution must exhaust the distinct retained suffix", err)
	}
	control, withdrawn := first.Entries[0], second.Entries[0]
	originalRetained := false
	for _, entry := range []organizationpg.DirectoryTeamMemberInventoryEntry{control, withdrawn} {
		if entry == retained {
			originalRetained = true
		}
		if !entry.Parent.Active || entry.Parent.RetainedGrantVersion != 0 || entry.Source.Scope != entry.Parent.Scope ||
			entry.Parent.Scope.UserID != member.UserID || entry.Parent.Scope.TeamID != team ||
			entry.Source.MemberResourceID != organization.ID(member.MemberID) ||
			entry.Source.ProviderVersion != generation.ProviderVersion || entry.Source.MappingVersion != generation.MappingVersion ||
			entry.Source.ConnectionVersion != source.config.ConnectionVersion {
			t.Fatal("ordinary parents must retain their exact producer and source provenance")
		}
		groupID := string(entry.Parent.Scope.GroupID)
		current, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupGet,
			Credential: source.bearer, ResourceID: groupID})
		if err != nil || current.Status != http.StatusOK {
			t.Fatal("read the exact ordinary Group before its owner changes the direct edge", err)
		}
		body := presentBody
		if entry.Parent.Scope == withdrawn.Parent.Scope {
			body = []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Retained passage ordinary source","members":[]}`)
		}
		changed, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupReplace,
			Credential: source.bearer, ResourceID: groupID, IfMatch: current.ETag,
			ContentType: "application/scim+json", Body: body,
			IdempotencyKey: "reference-source-pass-retained-edge-" + groupID})
		if err != nil || changed.Status != http.StatusOK {
			t.Fatal("establish present first edge and absent second edge through ordinary SCIM", err)
		}
	}
	if !originalRetained {
		t.Fatal("second admission replaced the original ordinary parent or its exact provenance")
	}
	observation, err := source.groups.ObserveDirectorySource(ctx, source.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	users, err := source.groups.ReadDirectoryUserStates(ctx, observation,
		[]scimpg.DirectoryUserTarget{{ResourceID: member.MemberID, UserID: member.UserID}})
	if err != nil || len(users) != 1 || users[0].State != scimpg.DirectoryMembershipUserActive {
		t.Fatal("ordinary Group withdrawal must leave the canonical mapped User active", err)
	}
	edges, err := source.groups.ReadDirectoryGroupEdgeStates(ctx, observation, []scimpg.DirectoryGroupRoleEdge{
		{GroupID: string(control.Parent.Scope.GroupID), MemberResourceID: member.MemberID, UserID: member.UserID},
		{GroupID: string(withdrawn.Parent.Scope.GroupID), MemberResourceID: member.MemberID, UserID: member.UserID},
	})
	if err != nil || len(edges) != 2 || edges[0] != scimpg.DirectoryGroupEdgePresent || edges[1] != scimpg.DirectoryGroupEdgeAbsent {
		t.Fatal("source owners must independently prove the control and eligible absent edge", err)
	}
	access, err := organizations.ObserveDirectoryTeamMembership(ctx, withdrawn.Parent.Scope)
	if err != nil || !access.Local || !access.Source {
		t.Fatal("source absence must leave independent local access and original source effect untouched", err)
	}
	current, err := admin.Status(ctx, generation.ID)
	if err != nil || current.Checkpoint != admitted.Checkpoint {
		t.Fatal("ordinary SCIM change must not advance the historical generation", err)
	}
	closed, err := admin.Cancel(ctx, ssopg.DirectorySyncCancelRequest{GenerationID: generation.ID,
		ExpectedVersion: current.Version, Key: enterpriseKey(t, "source-pass-retained-predecessor")})
	if err != nil || closed.Generation.State != ssopg.DirectorySyncCanceled || closed.Generation.Checkpoint != current.Checkpoint {
		t.Fatal("close only the historical generation through its genuine browser owner", err)
	}
	return referenceDirectorySourcePassRetainedWithdrawalFixture{
		apply: reference.DirectoryMixedApplyConfiguration{
			Users: scimorganization.DirectoryUserMappingConfig{TenantID: mapping.TenantID,
				OrganizationID: mapping.OrganizationID, ProviderID: mapping.ProviderID,
				ConnectionID: mapping.ConnectionID, MappingVersion: mapping.MappingVersion,
				Members: mapping.Members, AllowAdmission: true, AllowWithdrawal: true},
			Groups: &mapping, Authorization: referenceDirectoryPolicy{}, ApplyAuthorization: referenceDirectoryPolicy{},
			MaximumMembers: 100, MaximumPerUser: 10,
		},
		historical: closed.Generation, control: control, withdrawn: withdrawn, activeUser: users[0], localAccess: access,
		source: source, organizations: organizations,
	}
}

func proveReferenceDirectoryRetainedSourcePassJourney(t *testing.T, ctx context.Context, f liveStores,
	fixture referenceDirectorySourcePassRetainedWithdrawalFixture, binding referenceDirectorySourcePassBinding,
	rebind func(context.Context, reference.DirectoryMixedApplyConfiguration) *reference.DirectoryMixedApplyService) {
	t.Helper()
	if binding.Start == nil || binding.Status == nil || rebind == nil || fixture.organizations == nil {
		t.Fatal("retained passage requires the genuine HTTPS operator and ordinary owners")
	}
	apply := fixture.apply
	apply.SourcePass, apply.RetainPendingInput, apply.SourcePassGroupWithdrawal = true, true, true
	worker, started := binding.Start(ctx, apply)
	if worker == nil || started.GenerationID == "" || started.GenerationID == fixture.historical.ID ||
		started.ProviderID != string(fixture.historical.Provider) || started.MappingVersion != fixture.historical.MappingVersion || started.Mode != "apply" ||
		started.Completion.Outcome != "committed" || started.Completion.CommandID != started.GenerationID {
		t.Fatal("HTTPS Start must commit the selected next generation on the original provider")
	}
	initial := binding.Status(started.GenerationID)
	if initial.GenerationID != started.GenerationID || initial.State != "running" || initial.Version != 1 ||
		initial.ReadCount != 0 || initial.AppliedCount != 0 || initial.RejectedCount != 0 || initial.Checkpoint == "" {
		t.Fatal("HTTPS Status must expose the original untouched source-pass predecessor")
	}
	type frontier struct {
		phase             string
		cursor            []byte
		connection, epoch uint64
		until             time.Time
		clear             bool
	}
	readFrontier := func() frontier {
		t.Helper()
		var got frontier
		if err := f.pool.Raw().QueryRow(ctx, `SELECT source_pass_phase,source_pass_cursor,
 source_pass_connection_version::bigint,source_pass_epoch::bigint,source_pass_valid_until,
 pending_batch IS NULL AND pending_original IS NULL AND source_pass_pending_page IS NULL
 AND source_pass_prepared_marker IS NULL AND source_pass_prepared_original IS NULL
 FROM sso_providers.directory_sync_generations WHERE generation_id=$1`, string(started.GenerationID)).
			Scan(&got.phase, &got.cursor, &got.connection, &got.epoch, &got.until, &got.clear); err != nil {
			t.Fatal("read only the selected generation's genuine durable frontier", err)
		}
		return got
	}
	original := readFrontier()
	if original.phase != "users-start-withdrawal" || original.connection == 0 || original.epoch == 0 ||
		!original.clear || !time.Now().Before(original.until) {
		t.Fatal("HTTPS Start failed to freeze the selected original source epoch and cutoff")
	}
	assertOriginal := func() frontier {
		t.Helper()
		got := readFrontier()
		if got.connection != original.connection || got.epoch != original.epoch || !got.until.Equal(original.until) || !got.clear {
			t.Fatal("normal page advancement or reconstruction renewed original authority or retained unresolved custody")
		}
		return got
	}
	assertReceipt := func(result ssopg.DirectorySourcePassAdvanceResult, expected uint64) {
		t.Helper()
		r := result.Completion
		if r.Validate() != nil || r.Outcome != identity.CommitOutcomeCommitted || r.Feature == nil ||
			r.Feature.BeforeVersion != expected || r.Feature.AfterVersion != expected+1 ||
			r.Binding.RecordID != string(started.GenerationID) || r.Binding.ActorKind != authorization.SubjectServiceAccount ||
			r.Binding.ActorID != referenceDirectorySCIMActor || r.Binding.OperationID != "identity.sso.directory-sync.advance-source-pass" {
			t.Fatal("normal page result lost the original native Advance receipt or service-account attribution")
		}
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: 1 << 20}
	request := ssopg.DirectorySourcePassAdvanceRequest{GenerationID: started.GenerationID,
		ProviderID: fixture.historical.Provider, ExpectedVersion: initial.Version,
		UserBudget: budget, GroupBudget: budget, MaximumEdges: 1}
	sawUsers, sawGroups := false, false
	for page := 0; page < 16; page++ {
		current := binding.Status(started.GenerationID)
		front := assertOriginal()
		if front.phase == "retained-groups-start" {
			break
		}
		switch front.phase {
		case "users-start-withdrawal", "users-withdrawal":
			sawUsers = true
		case "groups-start-withdrawal", "groups-withdrawal":
			sawGroups = true
		default:
			t.Fatal("selected pass bypassed its original positive phases or retained inventory", front.phase)
		}
		if page == 15 {
			t.Fatal("bounded real source did not reach retained inventory")
		}
		request.ExpectedVersion = current.Version
		advanced, err := worker.AdvanceSourcePassPage(ctx, request)
		if err != nil {
			t.Fatal("advance original positive User and Group pages through the real worker", err)
		}
		assertReceipt(advanced, request.ExpectedVersion)
	}
	if !sawUsers || !sawGroups || assertOriginal().phase != "retained-groups-start" {
		t.Fatal("selected pass did not traverse both original positive phases before retained inspection")
	}
	protected := func() string {
		t.Helper()
		var snapshot string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM scim.users r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM scim.groups r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.memberships r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.team_memberships r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_team_role_grants r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_team_grants r
  WHERE NOT(tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7)),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM organization.directory_team_member_sources r
  WHERE NOT(tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7))
 )::text`, string(fixture.withdrawn.Parent.Scope.TenantID), string(fixture.withdrawn.Parent.Scope.OrganizationID),
			string(fixture.withdrawn.Parent.Scope.ProviderID), string(fixture.withdrawn.Parent.Scope.ConnectionID),
			string(fixture.withdrawn.Parent.Scope.GroupID), string(fixture.withdrawn.Parent.Scope.TeamID),
			string(fixture.withdrawn.Parent.Scope.UserID)).Scan(&snapshot); err != nil {
			t.Fatal("observe original source, independent permissions and non-target contribution without writing fixtures", err)
		}
		return snapshot
	}
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: apply.Users.TenantID,
		OrganizationID: apply.Users.OrganizationID, ProviderID: organization.ID(apply.Users.ProviderID),
		ConnectionID: organization.ID(apply.Users.ConnectionID), SourceGeneration: fixture.historical.ProviderVersion,
		MappingVersion: apply.Users.MappingVersion}
	assertInventory := func(withdrawn bool) {
		t.Helper()
		entries, err := fixture.organizations.ObserveDirectoryTeamMemberInventory(ctx, scope, 2)
		want := fixture.withdrawn
		if withdrawn {
			want.Parent.Active, want.Parent.Version = false, want.Parent.Version+1
		}
		if err != nil || !entries.Complete || len(entries.Entries) != 2 || entries.Entries[0] != fixture.control || entries.Entries[1] != want {
			t.Fatal("retained page changed the present control, exact provenance or wrong ordinary contribution", err)
		}
		access, err := fixture.organizations.ObserveDirectoryTeamMembership(ctx, fixture.withdrawn.Parent.Scope)
		wantAccess := fixture.localAccess
		if withdrawn {
			wantAccess.Source, wantAccess.Version = false, wantAccess.Version+1
		}
		if err != nil || access != wantAccess || !access.Local {
			t.Fatal("withdrawal lost the separate local grant or changed an unrelated membership incarnation", err)
		}
		observed, err := fixture.source.groups.ObserveDirectorySource(ctx, fixture.source.config.Scope)
		if err != nil {
			t.Fatal(err)
		}
		users, err := fixture.source.groups.ReadDirectoryUserStates(ctx, observed, []scimpg.DirectoryUserTarget{{
			ResourceID: string(fixture.withdrawn.Source.MemberResourceID), UserID: fixture.withdrawn.Parent.Scope.UserID}})
		if err != nil || len(users) != 1 || users[0] != fixture.activeUser {
			t.Fatal("ordinary Group removal changed the still-active mapped User or its exact source revision", err)
		}
	}
	assertInventory(false)
	before, preserved := binding.Status(started.GenerationID), protected()
	request.ExpectedVersion = before.Version
	first, err := worker.AdvanceSourcePassPage(ctx, request)
	if err != nil {
		t.Fatal("settle only the real first retained parent page", err)
	}
	assertReceipt(first, request.ExpectedVersion)
	firstStatus, continuation := binding.Status(started.GenerationID), assertOriginal()
	if continuation.phase != "retained-groups" || len(continuation.cursor) == 0 ||
		firstStatus.Version != first.Completion.Feature.AfterVersion || firstStatus.Checkpoint != before.Checkpoint ||
		firstStatus.ReadCount != before.ReadCount || firstStatus.AppliedCount != before.AppliedCount ||
		firstStatus.RejectedCount != before.RejectedCount || protected() != preserved {
		t.Fatal("present first retained page invented effects or lost its genuine original continuation")
	}
	assertInventory(false)
	worker = rebind(ctx, apply)
	if worker == nil || binding.Status(started.GenerationID) != firstStatus || !reflect.DeepEqual(assertOriginal(), continuation) || protected() != preserved {
		t.Fatal("fresh graph reconstruction changed the held durable predecessor, cursor, deadline or protected effects")
	}
	request.ExpectedVersion = firstStatus.Version
	second, err := worker.AdvanceSourcePassPage(ctx, request)
	if err != nil {
		t.Fatal("fresh worker did not consume the exact second retained page", err)
	}
	assertReceipt(second, request.ExpectedVersion+1)
	secondStatus := binding.Status(started.GenerationID)
	if assertOriginal().phase != "inventory-exhausted" || secondStatus.State != "running" ||
		secondStatus.Version != second.Completion.Feature.AfterVersion || secondStatus.Checkpoint == firstStatus.Checkpoint ||
		secondStatus.ReadCount != firstStatus.ReadCount+1 || secondStatus.AppliedCount != firstStatus.AppliedCount+1 ||
		secondStatus.RejectedCount != firstStatus.RejectedCount || protected() != preserved {
		t.Fatal("second retained page did not remove exactly its sole eligible source-owned effect")
	}
	assertInventory(true)
	replayed, err := worker.AdvanceSourcePassPage(ctx, request)
	if err != nil || !reflect.DeepEqual(replayed, second) || binding.Status(started.GenerationID) != secondStatus ||
		assertOriginal().phase != "inventory-exhausted" || protected() != preserved {
		t.Fatal("explicit original retry changed its receipt, checkpoint, counts, source authority or independent permissions", err)
	}
	assertInventory(true)
	finished, err := worker.FinishSourcePass(ctx, started.GenerationID, request.ProviderID)
	if err != nil || finished.Completion.Validate() != nil || finished.Completion.Outcome != identity.CommitOutcomeCommitted ||
		finished.Completion.Binding.ActorID != referenceDirectorySCIMActor || finished.Generation.State != ssopg.DirectorySyncFinished ||
		finished.Generation.Version != secondStatus.Version+1 {
		t.Fatal("finish could not certify exhaustion of the original selected retained pass", err)
	}
	final := binding.Status(started.GenerationID)
	if final.State != "finished" || final.Version != finished.Generation.Version || final.Checkpoint != secondStatus.Checkpoint ||
		final.ReadCount != secondStatus.ReadCount || final.AppliedCount != secondStatus.AppliedCount || final.RejectedCount != secondStatus.RejectedCount ||
		assertOriginal().phase != "inventory-exhausted" || protected() != preserved {
		t.Fatal("HTTPS Status did not retain the exact exhausted checkpoint, counts and independent permissions after Finish")
	}
	assertInventory(true)
}

func bindReferenceRetainedWithdrawalOrdinaryGraph(t *testing.T, ctx context.Context,
	selected reference.StoreConfiguration, deps reference.ReferenceDependencies,
	configs []deliverypg.WorkerConfig, apply reference.DirectoryGroupApplyConfiguration) *reference.DirectoryGroupApplyService {
	t.Helper()
	directory, source := *selected.DirectorySync, *selected.DirectorySync.GroupSource
	source.Apply = &apply
	directory.GroupSource = &source
	selected.DirectorySync, selected.HTTPDirectorySync = &directory, nil
	// Ordinary Apply must retain native member-source attribution, as in the
	// incumbent paged withdrawal fixture; schema presence alone does not select it.
	stores, err := reference.ComposeStoresWithDirectoryMemberInventory(selected, deps, reference.DirectoryMemberInventoryValidate)
	if err != nil {
		t.Fatal("compose the existing provenance-retaining ordinary owner", err)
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
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize the original ordinary member-source owner", err)
	}
	worker, err := features.DirectoryGroupApply()
	if err != nil {
		t.Fatal(err)
	}
	return worker
}
