//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresSCIMGroupRepairHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		scimManagedRead: true, scimManagedCreate: true, scimManagedUsersCreate: true,
		scimManagedUsersList: true, scimManagedUsersGet: true,
		scimManagedConnectionReconcile: true, scimGroupRepair: true,
	})
}

func configureReferenceSCIMGroupRepair(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	configureReferenceSCIMGroupWithdrawal(t, c)
}

func proveReferenceSCIMGroupRepairHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	workers []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, features reference.FeatureSet, client *http.Client, base, origin string,
	cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource, publish func(http.Handler)) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	policy := c.HTTPManagedSCIMConnectionReconcile.Native.Authorization.(*referenceManagedWithdrawalPolicy)
	policy.base.base.mu.Lock()
	policy.base.base.actor = human.user
	policy.base.base.mu.Unlock()
	provisioning := c.HTTPManagedSCIMCreate.Provisioning
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{TenantID: otpTenant,
		PolicyNamespace: provisioning.AuthorityNamespace, SubjectID: authorization.SubjectID(provisioning.ActorID)}, time.Second); err != nil {
		t.Fatal(err)
	}
	call := referenceDirectoryHTTPSCaller(t, ctx, client, base, origin, human, csrf)
	var created struct {
		Connection scimhttp.ManagedConnectionView `json:"connection"`
		Bearer     string                         `json:"bearer"`
	}
	createBody := fmt.Sprintf(`{"organizationID":%q,"providerID":%q,"mappings":[{"source":"userName","target":%q,"writable":true}]}`,
		referenceDirectoryOrganization, referenceDirectoryProvider, provisioning.UserNameField)
	if json.Unmarshal(call(http.MethodPost, "/v1/scim/connection-create", createBody, "reference-group-repair-source", false, http.StatusOK), &created) != nil || created.Bearer == "" {
		t.Fatal("create the actual managed source through the existing HTTPS owner")
	}
	native := referenceManagedUsersNative(t, c, source, referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate))
	bearer := authentication.NewBearerCredential(created.Bearer)
	user, err := native.ExecuteManagedProvisioning(ctx, otpTenant, scim.Request{Operation: scim.UserCreate, Credential: bearer,
		IdempotencyKey: "reference-group-repair-user", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ReferenceGroupRepair","active":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	resource := referenceDirectorySCIMResourceID(t, user, http.StatusCreated)
	var target identity.UserID
	if err := f.pool.Raw().QueryRow(ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND connection_id=$2 AND resource_id=$3`, otpTenant, string(created.Connection.ConnectionID), resource).Scan(&target); err != nil {
		t.Fatal("read the canonical identity actually linked by the native source", err)
	}
	policy.mu.Lock()
	policy.target = target
	policy.mu.Unlock()
	admit := func(context.Context, scim.ProtocolClient) *scim.Error { return nil }
	// groups[1] is an independent source; groups[2] is the next repair page.
	groups := make([]string, 3)
	for i := range groups {
		out, err := native.ExecuteManagedAdmittedGroupCreate(ctx, otpTenant, scim.Request{Operation: scim.GroupCreate, Credential: bearer,
			IdempotencyKey: fmt.Sprintf("reference-group-repair-group-%d", i), ContentType: "application/scim+json",
			Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Group source","members":[{"type":"User","value":"` + resource + `"}]}`)}, scim.DefaultGroupMembers, admit)
		if err != nil {
			t.Fatal(err)
		}
		groups[i] = referenceDirectorySCIMResourceID(t, out, http.StatusCreated)
	}
	organizations, err := organizationpg.NewRepository(f.pool, c.Organization.Repository)
	if err != nil {
		t.Fatal(err)
	}
	epoch := func() uint64 {
		t.Helper()
		o, err := organizations.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization})
		if err != nil {
			t.Fatal(err)
		}
		return o.Version
	}
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	committed := func(result organization.StoreResult, err error) {
		t.Helper()
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("prepare actual ordinary organization target", err)
		}
	}
	committed(port.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "group-parent-member"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), UserID: target, Role: organization.RoleMember, CorrelationID: "group-parent-member"}, "127.0.0.1"))
	teamSubject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	team := organization.ID(teamSubject)
	committed(port.CreateTeam(ctx, organization.CreateTeamOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "group-parent-team"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), TeamID: team, Name: "Local source control", CorrelationID: "group-parent-team"}, "127.0.0.1"))
	committed(port.AddTeamMember(ctx, organization.AddTeamMemberOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "group-parent-local"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), TeamID: team, TeamVersion: 1, UserID: target, OrganizationMemberVersion: 1, CorrelationID: "group-parent-local"}, "127.0.0.1"))
	// The borrowed SSO contributor's existing owner history precedes its
	// generation/child admission. No successful grant or receipt is seeded.
	history, err := (organizationpg.DirectoryTeamGrantMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install borrowed SSO team's existing native history", err)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO sso_providers.providers
 (tenant_id,organization_id,provider_id,issuer_digest,configuration_envelope,mapping_version,pending_domains,
 metadata_version,metadata_configuration_envelope,metadata_mapping_version,enabled,enablement_proof,enablement_credential_generation)
 VALUES($1,$2,$3,$4,$5,1,1,3,$5,2,true,$5,1)`, otpTenant, referenceDirectoryOrganization, referenceDirectoryProvider, bytes.Repeat([]byte{0x41}, 32), []byte("installed-provider-fixture")); err != nil {
		t.Fatal("install pre-existing provider metadata, not generation/grant success", err)
	}
	providerConfig := referenceSCIMGroupWithdrawalProvider(t, f, c, deps, organizations)
	token, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := ssopg.NewDirectorySyncBrowserService(f.pool, providerConfig, ssopg.DirectorySyncBrowserConfig{
		TenantID: otpTenant, Network: "127.0.0.1", OrganizationID: referenceDirectoryOrganization, ConnectionID: string(created.Connection.ConnectionID),
		Cookie: authentication.NewBearerCredential(cookies[0].Value), CSRF: token, CSRFKeys: c.Session.CSRFKeys, Authority: referenceDirectoryPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	started, err := directory.Start(ctx, ssopg.DirectorySyncStartRequest{ProviderID: referenceDirectoryProvider, ProviderVersion: 3,
		MappingVersion: 2, Mode: ssopg.DirectorySyncApply, Key: enterpriseKey(t, "group-parent-generation")})
	if err != nil || started.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("admit genuine browser generation before selecting Group Apply", err)
	}
	generation := started.Generation
	scope := scim.Scope{TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization, ProviderID: referenceDirectoryProvider, ConnectionID: string(created.Connection.ConnectionID)}
	groupSource, err := native.DirectoryGroupsSource(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	mapping := scimorganization.DirectoryMappingConfig{TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization, ProviderID: referenceDirectoryProvider,
		ConnectionID: scope.ConnectionID, MappingVersion: 2,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: groups[0], TeamID: team}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: resource, UserID: target}}}
	batchFor := func(group string, action sso.DirectoryMembershipAction) sso.DirectoryDeltaBatch {
		t.Helper()
		delta, err := sso.NewDirectoryGroupMembershipDelta(commandIDForReference(t), group, resource, action)
		if err != nil {
			t.Fatal(err)
		}
		return sso.DirectoryDeltaBatch{TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization, ProviderID: referenceDirectoryProvider,
			ConnectionID: scope.ConnectionID, Generation: generation.Number, MappingVersion: 2, PredecessorCheckpoint: generation.Checkpoint, Deltas: []sso.DirectoryDelta{delta}}
	}
	workerFor := func(m scimorganization.DirectoryMappingConfig) *ssopg.DirectoryGroupSyncService {
		t.Helper()
		mapper, err := scimorganization.NewDirectoryMapper(m)
		if err != nil {
			t.Fatal(err)
		}
		worker, err := ssopg.NewDirectoryGroupSyncService(f.pool, ssopg.DirectoryGroupSyncConfig{TenantID: otpTenant,
			OrganizationID: referenceDirectoryOrganization, ConnectionID: scope.ConnectionID, Clock: providerConfig.Clock,
			MaximumDuration: 4 * time.Second, PolicyID: providerConfig.PolicyID, PolicyVersion: 9, Coordinator: providerConfig.Coordinator},
			ssopg.DirectorySyncGroupEdgesConfig{Source: groupSource, Mapping: mapper, Authorization: referenceDirectoryPolicy{},
				ApplyAuthorization: referenceDirectoryPolicy{}, AuthorityNamespace: provisioning.AuthorityNamespace})
		if err != nil {
			t.Fatal(err)
		}
		return worker
	}
	for _, group := range groups[1:2] {
		selectedMapping := mapping
		selectedMapping.Groups = []scimorganization.DirectoryGroupTeamMapping{{GroupID: group, TeamID: team}}
		result, err := workerFor(selectedMapping).Apply(ctx, generation.ID, batchFor(group, sso.DirectoryMembershipAdd))
		if err != nil || len(result.ChildOutcomes) != 1 || result.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("prepare real independent source grants through registered SSO children", err)
		}
		generation, err = directory.Status(ctx, generation.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	original := batchFor(groups[0], sso.DirectoryMembershipAdd)
	contributor, err := workerFor(mapping).ForGeneration(generation.ID)
	if err != nil {
		t.Fatal(err)
	}
	selection := *c.HTTPManagedSCIMConnectionReconcile
	selection.GroupRepair = &reference.ManagedSCIMGroupRepairConfiguration{Mapping: mapping,
		Original: scimpg.ManagedConnectionGroupRepairConfig{GenerationID: generation.ID, Batch: original, Contributor: contributor}}
	c.HTTPManagedSCIMConnectionReconcile = &selection
	features = rebindReferenceSCIMGroupWithdrawal(t, ctx, c, deps, workers, serverConfig, publish)
	request := fmt.Sprintf(`{"connectionID":%q,"expectedVersion":1,"mode":"apply","limit":1}`, created.Connection.ConnectionID)
	const route = "/v1/scim/connection-reconcile"
	const key = "reference-group-repair-original"
	before := referenceSCIMGroupWithdrawalProtected(t, ctx, f, groups[0])
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("Origin", "https://different.example.test") },
		func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
	} {
		call(http.MethodPost, route, request, key, true, http.StatusForbidden, change)
		if referenceSCIMGroupWithdrawalProtected(t, ctx, f, groups[0]) != before {
			t.Fatal("denied HTTP Group Apply changed independent state")
		}
	}
	first := call(http.MethodPost, route, request, key, true, http.StatusOK)
	var result struct {
		Result struct {
			Mode     string
			Examined uint32
			Counts   scim.ConnectionReconcileCounts
		}
	}
	if json.Unmarshal(first, &result) != nil || result.Result.Mode != "apply" || result.Result.Examined != 1 || result.Result.Counts != (scim.ConnectionReconcileCounts{Update: 1}) {
		t.Fatal("existing HTTPS route did not report only the real Group source repair")
	}
	if again := call(http.MethodPost, route, request, key, true, http.StatusOK); !bytes.Equal(again, first) || referenceSCIMGroupWithdrawalProtected(t, ctx, f, groups[0]) != before {
		t.Fatal("HTTP retry changed original result or local/different-source authority")
	}
	var parents, children int
	var active bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-reconcile-apply' AND state='committed'),
 (SELECT count(*) FROM identity.commands WHERE purpose=$2 AND state='committed'),active FROM organization.directory_team_grants WHERE group_id=$1`,
		groups[0], sso.DirectoryTeamMembershipOperation().OperationID).Scan(&parents, &children, &active); err != nil || parents != 1 || children != 2 || !active {
		t.Fatal("HTTP Group repair duplicated or bypassed original native custody", parents, children, active, err)
	}
	proveReferenceSCIMGroupRepairNextPage(t, ctx, f, c, deps, workers, serverConfig, publish, call, referenceSCIMGroupRepairPages{
		route: route, request: request, key: key, first: first, groups: groups, mapping: mapping, original: original,
		generation: generation.ID, status: directory.Status, batchFor: batchFor, workerFor: workerFor, ordinary: contributor})
}

type referenceSCIMGroupRepairPages struct {
	route, request, key string
	first               []byte
	groups              []string
	mapping             scimorganization.DirectoryMappingConfig
	original            sso.DirectoryDeltaBatch
	generation          identity.CommandID
	status              func(context.Context, identity.CommandID) (ssopg.DirectorySyncGeneration, error)
	batchFor            func(string, sso.DirectoryMembershipAction) sso.DirectoryDeltaBatch
	workerFor           func(scimorganization.DirectoryMappingConfig) *ssopg.DirectoryGroupSyncService
	ordinary            sso.DirectorySyncContributor
}

// The next Group page repairs a distinct mapped Group in the same generation,
// admitted on the first page's committed checkpoint. The first page's original
// HTTPS result stays exactly replayable only through retained Group replay.
func proveReferenceSCIMGroupRepairNextPage(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	workers []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, publish func(http.Handler),
	call func(string, string, string, string, bool, int, ...func(*http.Request)) []byte, x referenceSCIMGroupRepairPages) {
	t.Helper()
	selectPage := func(mapping scimorganization.DirectoryMappingConfig, batch sso.DirectoryDeltaBatch, contributor sso.DirectorySyncContributor) {
		t.Helper()
		selection := *c.HTTPManagedSCIMConnectionReconcile
		selection.GroupRepair = &reference.ManagedSCIMGroupRepairConfiguration{Mapping: mapping,
			Original: scimpg.ManagedConnectionGroupRepairConfig{GenerationID: x.generation, Batch: batch, Contributor: contributor}}
		c.HTTPManagedSCIMConnectionReconcile = &selection
		rebindReferenceSCIMGroupWithdrawal(t, ctx, c, deps, workers, serverConfig, publish)
	}
	retained := func(mapping scimorganization.DirectoryMappingConfig) sso.DirectorySyncContributor {
		t.Helper()
		contributor, err := x.workerFor(mapping).ForGenerationWithRetainedGroupReplay(x.generation)
		if err != nil {
			t.Fatal(err)
		}
		return contributor
	}
	firstPage, err := x.status(ctx, x.generation)
	if err != nil || firstPage.State != ssopg.DirectorySyncRunning || firstPage.Checkpoint == x.original.PredecessorCheckpoint {
		t.Fatal("first Group page did not advance its running generation", err)
	}
	nextMapping := x.mapping
	nextMapping.Groups = []scimorganization.DirectoryGroupTeamMapping{{GroupID: x.groups[2], TeamID: x.mapping.Groups[0].TeamID}}
	next := x.batchFor(x.groups[2], sso.DirectoryMembershipAdd)
	next.PredecessorCheckpoint = firstPage.Checkpoint
	selectPage(nextMapping, next, retained(nextMapping))
	var result struct {
		Result struct {
			Mode     string
			Examined uint32
			Counts   scim.ConnectionReconcileCounts
		}
	}
	second := call(http.MethodPost, x.route, x.request, "reference-group-repair-next-page", true, http.StatusOK)
	if json.Unmarshal(second, &result) != nil || result.Result.Mode != "apply" || result.Result.Examined != 1 || result.Result.Counts != (scim.ConnectionReconcileCounts{Update: 1}) {
		t.Fatal("next Group page did not report only its own source repair")
	}
	secondPage, err := x.status(ctx, x.generation)
	if err != nil || secondPage.State != ssopg.DirectorySyncRunning || secondPage.Checkpoint == firstPage.Checkpoint ||
		secondPage.AppliedCount != firstPage.AppliedCount+1 || secondPage.ReadCount != firstPage.ReadCount+1 {
		t.Fatal("next Group page did not advance the same generation exactly once", err)
	}
	var nextActive bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT active FROM organization.directory_team_grants WHERE group_id=$1`, x.groups[2]).Scan(&nextActive); err != nil || !nextActive {
		t.Fatal("next Group page did not install its own active source grant", nextActive, err)
	}
	settled := referenceSCIMGroupWithdrawalProtected(t, ctx, f, x.groups[0])
	counts := func() (parents, children int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-reconcile-apply' AND state='committed'),
 (SELECT count(*) FROM identity.commands WHERE purpose=$1 AND state='committed')`, sso.DirectoryTeamMembershipOperation().OperationID).Scan(&parents, &children); err != nil {
			t.Fatal(err)
		}
		return parents, children
	}
	if parents, children := counts(); parents != 2 || children != 3 {
		t.Fatal("next Group page duplicated or bypassed native custody", parents, children)
	}
	// The ordinary first-page owner refuses once a later page advanced the
	// generation; it neither reports success nor changes authority.
	selectPage(x.mapping, x.original, x.ordinary)
	if again := call(http.MethodPost, x.route, x.request, x.key, true, http.StatusServiceUnavailable); bytes.Equal(again, x.first) || referenceSCIMGroupWithdrawalProtected(t, ctx, f, x.groups[0]) != settled {
		t.Fatal("ordinary first-page retry disclosed success after the generation advanced")
	}
	// The retained first-page owner returns the exact original HTTPS result.
	selectPage(x.mapping, x.original, retained(x.mapping))
	for range 2 {
		if again := call(http.MethodPost, x.route, x.request, x.key, true, http.StatusOK); !bytes.Equal(again, x.first) {
			t.Fatal("first Group page lost its exact original result after the next page")
		}
	}
	if final, err := x.status(ctx, x.generation); err != nil || final != secondPage || referenceSCIMGroupWithdrawalProtected(t, ctx, f, x.groups[0]) != settled {
		t.Fatal("first-page replay changed the generation or authority", err)
	}
	if parents, children := counts(); parents != 2 || children != 3 {
		t.Fatal("first-page replay repeated native effects", parents, children)
	}
}
