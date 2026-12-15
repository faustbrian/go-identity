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

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpg "github.com/faustbrian/go-scim/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type referenceNewProviderRetainedRolePolicy struct {
	referenceDirectoryPolicy
	generation identity.CommandID
}

func (p referenceNewProviderRetainedRolePolicy) ObserveDirectoryRoleAuthorization(ctx context.Context, d authorization.DecisionContext, version uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	if d.Request.Action != "identity.sso.directory-sync-inspect-retained-role-inventory-drift" {
		return p.referenceDirectoryPolicy.ObserveDirectoryRoleAuthorization(ctx, d, version)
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

func proveReferenceNewProviderRetainedRolePreview(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig,
	original reference.FeatureSet, human organizationTestHuman, provider sso.ProviderID, providerVersion, mappingVersion uint64, discoveredRoleWithdrawal, pagedRoleWithdrawal bool) {
	t.Helper()
	const connection = "reference-new-provider-role-source"
	policy := referenceDirectoryPolicy{}
	source := newReferenceDirectorySCIMSource(t, f.pool, deps.EnvelopeKeys.(*keyring.Provider), scim.Scope{
		TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization, ProviderID: string(provider), ConnectionID: connection,
	}, referenceDirectorySCIMPolicy{}, 9, c.OTP.Store.GlobalAuthorityID)
	// The original role journey bootstrapped this tenant-wide service account.
	// A fresh provider/connection does not create another authority scope.
	prior := c.DirectorySync.GroupSource.SCIM
	authorityScope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(source.config.Scope.TenantID),
		PolicyNamespace: source.config.AuthorityNamespace, SubjectID: authorization.SubjectID(source.config.ActorID)}
	priorScope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(prior.Scope.TenantID),
		PolicyNamespace: prior.AuthorityNamespace, SubjectID: authorization.SubjectID(prior.ActorID)}
	if authorityScope != priorScope {
		t.Fatal("the NEW connection did not retain the genuine original service-account scope")
	}
	authorities, err := authoritypg.NewAuthorityStore(f.pool.Raw(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := authorities.Get(ctx, authorityScope)
	if err != nil || authority.Scope != priorScope || authority.Version != 1 {
		t.Fatal("read the exact original service-account lifecycle epoch without bootstrapping or resetting it", err)
	}
	priorNative, err := scimpg.NewService(f.pool, prior, deps.EnvelopeKeys.(*keyring.Provider))
	if err != nil {
		t.Fatal(err)
	}
	priorGroups, err := scimpg.NewGroupsService(priorNative, c.DirectorySync.GroupSource.MaximumMembers)
	if err != nil {
		t.Fatal(err)
	}
	priorObservation, err := priorGroups.ObserveDirectorySource(ctx, prior.Scope)
	if err != nil {
		t.Fatal("the genuine original source account or connection is no longer live", err)
	}
	priorBindings, err := priorObservation.Bindings()
	if err != nil || priorBindings.Scope != prior.Scope || priorBindings.ActorID != source.config.ActorID || priorBindings.ConnectionVersion != prior.ConnectionVersion {
		t.Fatal("the original source owner did not retain its exact account, connection and lifecycle", err)
	}
	if current, err := authorities.Get(ctx, authorityScope); err != nil || current != authority {
		t.Fatal("the original service-account authority changed during source reuse", err)
	}
	if installed, err := source.native.InitializeConfiguredConnection(ctx); err != nil || installed.Outcome != identity.CommitOutcomeCommitted || installed.Version != 1 {
		t.Fatal("initialize only the NEW provider's configured source through SCIM", err)
	}
	user, err := source.native.Execute(ctx, scim.Request{Operation: scim.UserCreate, Credential: source.bearer, ContentType: "application/scim+json",
		IdempotencyKey: "reference-new-provider-role-user", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"NewProviderRoleMember","active":true}`)})
	if err != nil {
		t.Fatal("create the real NEW source's canonical local identity", err)
	}
	resource := referenceDirectorySCIMResourceID(t, user, http.StatusCreated)
	observation, err := source.groups.ObserveDirectorySource(ctx, source.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	users, err := source.groups.ReadDirectoryUserInventory(ctx, observation, scim.SnapshotBudget{Resources: 1, Bytes: source.config.Limits.SnapshotBytes})
	if err != nil || !users.Complete || len(users.Users) != 1 || users.Users[0].ResourceID != resource || users.Users[0].UserID == "" ||
		users.Users[0].State != scimpg.DirectoryMembershipUserActive || users.Users[0].Revision != user.ETag {
		t.Fatal("read the canonical identity link actually persisted by the source owner", err)
	}
	target := users.Users[0].UserID
	body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "New provider direct role", "members": []map[string]string{{"type": "User", "value": resource}}})
	if err != nil {
		t.Fatal(err)
	}
	group, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupCreate, Credential: source.bearer, ContentType: "application/scim+json",
		IdempotencyKey: "reference-new-provider-role-group", Body: body})
	if err != nil {
		t.Fatal("create the genuine direct Group edge on the NEW provider", err)
	}
	groupID := referenceDirectorySCIMResourceID(t, group, http.StatusCreated)
	organizations, err := organizationpg.NewRepository(f.pool, c.Organization.Repository)
	if err != nil {
		t.Fatal(err)
	}
	epoch := func() uint64 {
		t.Helper()
		current, err := organizations.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization})
		if err != nil {
			t.Fatal(err)
		}
		return current.Version
	}
	port, err := original.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	committed := func(result organization.StoreResult, err error) {
		t.Helper()
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("commit real organization target setup through its ordinary owner", err)
		}
	}
	committed(port.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "new-provider-role-member"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), UserID: target, Role: organization.RoleMember, CorrelationID: "new-provider-role-member"}, "127.0.0.1"))
	teamSubject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	roleSubject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	team, role := organization.ID(teamSubject), organization.ID(roleSubject)
	committed(port.CreateTeam(ctx, organization.CreateTeamOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "new-provider-role-team"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), TeamID: team, Name: "New provider readers", CorrelationID: "new-provider-role-team"}, "127.0.0.1"))
	committed(port.CreateDynamicRole(ctx, organization.CreateDynamicRoleOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "new-provider-role-definition"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), RoleID: role, Name: "New provider reader", CorrelationID: "new-provider-role-definition",
		Statements: []organization.RoleStatement{{PermissionID: "document-read", ResourceID: "one", Effect: authorization.Allow}}}, "127.0.0.1"))
	committed(port.AssignTeamDynamicRole(ctx, organization.AssignTeamDynamicRoleOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "new-provider-role-team-binding"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), TeamID: team, TeamVersion: 1, RoleID: role, RoleVersion: 1, CorrelationID: "new-provider-role-team-binding"}, "127.0.0.1"))
	committed(port.AssignDynamicRole(ctx, organization.AssignDynamicRoleOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "new-provider-role-local-binding"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), RoleID: role, RoleVersion: 1, UserID: target, OrganizationMemberVersion: 1, CorrelationID: "new-provider-role-local-binding"}, "127.0.0.1"))

	native := c.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	sessions, err := sessionpg.NewSessionService(f.pool, sessionpg.SessionServiceConfig{Repository: native.Execution.Repository,
		Profile: c.PasswordSignin.Native.Profile, Validation: validation})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := riskpg.NewRepository(c.Organization.Counters)
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	query := c.OTP.RequestKeys.Policy
	query.Authorization = policy
	coordinator := c.OTP.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	csrf, err := session.ParseCSRFToken(human.csrf)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := ssopg.NewDirectorySyncBrowserService(f.pool, ssopg.ProviderServiceConfig{Clock: native.Execution.Clock,
		MaximumDuration: 4 * time.Second, Sessions: sessions, Session: native.Execution.Repository,
		Profile: c.PasswordSignin.Native.Profile, LookupKeys: map[uint32]session.DigestKey{
			enterpriseLookupVersion(t, validation.LookupKeys[0]): validation.LookupKeys[0]}, Organizations: organizations,
		Authorization: policy, PolicyID: c.DirectorySync.PolicyID, PolicyVersion: 9, Counters: counters,
		RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: "issue-envelope"}, ssopg.DirectorySyncBrowserConfig{
		TenantID: otpTenant, Network: "127.0.0.1", OrganizationID: referenceDirectoryOrganization, ConnectionID: connection,
		Cookie: authentication.NewBearerCredential(human.cookies[0].Value), CSRF: csrf, CSRFKeys: c.Session.CSRFKeys, Authority: policy,
	})
	if err != nil {
		t.Fatal("compose genuine original-browser directory administration for the NEW source", err)
	}
	started, err := admin.Start(ctx, ssopg.DirectorySyncStartRequest{ProviderID: provider, ProviderVersion: providerVersion,
		MappingVersion: mappingVersion, Mode: ssopg.DirectorySyncApply, Key: enterpriseKey(t, "new-provider-role-generation")})
	if err != nil || started.Generation.State != ssopg.DirectorySyncRunning || started.Generation.Checkpoint == ([32]byte{}) ||
		started.Generation.Provider != provider || started.Generation.ProviderVersion != providerVersion || started.Generation.MappingVersion != mappingVersion {
		t.Fatal("start a fresh native running generation on the exact NEW source", err)
	}
	generation := started.Generation
	mapping := scimorganization.DirectoryRoleMappingConfig{Directory: scimorganization.DirectoryMappingConfig{
		TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization, ProviderID: provider, ConnectionID: connection, MappingVersion: mappingVersion,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: groupID, TeamID: team}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: resource, UserID: target}},
	}, Roles: []scimorganization.DirectoryGroupRoleMapping{{GroupID: groupID, TeamID: team, RoleID: role}}}
	bind := func(authorization ssopg.DirectorySyncRoleAuthorization) *reference.DirectoryGroupRoleApplyService {
		t.Helper()
		selected, directory := c, *c.DirectorySync
		directory.ConnectionID, directory.RequireSCIMSourceForStart, directory.ManagedSCIMStartSource = connection, false, nil
		directory.GroupSource = &reference.DirectoryGroupSourceConfiguration{SCIM: source.config, MaximumMembers: scim.DefaultGroupMembers,
			Roles: &reference.DirectoryGroupRoleConfiguration{Apply: &reference.DirectoryGroupRoleApplyConfiguration{
				Mapping: mapping, Authorization: policy, ApplyAuthorization: authorization,
			}}}
		selected.DirectorySync, selected.HTTPDirectorySync = &directory, nil
		stores, err := reference.ComposeStoresWithDirectoryRoleInventory(selected, deps, reference.DirectoryRoleInventoryValidate)
		if err != nil {
			t.Fatal(err)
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
		workers, err := reference.ComposeWorkers(stores, providers, workerConfigs...)
		if err != nil {
			t.Fatal(err)
		}
		features, err := reference.ComposeFeatures(stores, providers, workers)
		if err != nil {
			t.Fatal(err)
		}
		if err := features.Initialize(ctx); err != nil {
			t.Fatal(err)
		}
		worker, err := features.DirectoryGroupRoleApply()
		if err != nil {
			t.Fatal(err)
		}
		return worker
	}
	ordinary := bind(policy)
	inspector := bind(referenceNewProviderRetainedRolePolicy{generation: generation.ID})
	delta, err := sso.NewDirectoryGroupMembershipDelta(commandIDForReference(t), groupID, resource, sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	apply := ssopg.DirectoryGroupRoleApplyRequest{GenerationID: generation.ID, ProviderID: provider, MappingVersion: mappingVersion,
		PredecessorCheckpoint: generation.Checkpoint, Delta: delta}
	granted, err := ordinary.Apply(ctx, apply)
	if err != nil || len(granted.ChildOutcomes) != 1 || granted.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted ||
		granted.ChildOutcomes[0].Binding.UserID != target || granted.ChildOutcomes[0].Binding.ActorID != referenceDirectorySCIMActor ||
		granted.Checkpoint == generation.Checkpoint {
		t.Fatal("ordinary Reference role Apply did not create its real retained role and successor", err)
	}
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization,
		ProviderID: organization.ID(provider), ConnectionID: connection, SourceGeneration: providerVersion, MappingVersion: mappingVersion}
	retained, err := organizations.ObserveDirectoryTeamInventory(ctx, scope, 1)
	if err != nil || !retained.Complete || len(retained.Entries) != 1 || retained.Entries[0].Retained.RoleID != role ||
		retained.Entries[0].Retained.MemberResourceID != organization.ID(resource) || retained.Entries[0].Scope.UserID != target {
		t.Fatal("ordinary Apply did not retain the exact real role, resource and canonical local user", err)
	}
	withdrawn, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupReplace, Credential: source.bearer,
		ContentType: "application/scim+json", ResourceID: groupID, IfMatch: group.ETag, IdempotencyKey: "new-provider-role-source-withdrawal",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"New provider direct role","members":[]}`)})
	if err != nil || withdrawn.Status != http.StatusOK {
		t.Fatal("withdraw only the real source's direct Group edge through its owner", err)
	}
	type previewState struct {
		generation  ssopg.DirectorySyncGeneration
		attribution organizationpg.DirectoryTeamRoleAttribution
		access      organization.View
		counts      [4]int
	}
	observe := func() previewState {
		t.Helper()
		state := previewState{}
		state.generation, err = admin.Status(ctx, generation.ID)
		if err != nil {
			t.Fatal(err)
		}
		state.attribution, err = organizations.ObserveDirectoryTeamRoleAttribution(ctx, retained.Entries[0].Scope, role)
		if err != nil {
			t.Fatal(err)
		}
		state.access, err = organizations.Read(ctx, organization.Query{Operation: organization.CheckPermission, TenantID: otpTenant,
			OrganizationID: referenceDirectoryOrganization, ActorID: target, Limit: 10})
		if err != nil || len(state.access.DynamicRoles) != 1 || state.access.DynamicRoles[0].ID != role {
			t.Fatal("read the actual member's independent local permission-role projection", err)
		}
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.commands), (SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM audit.records), (SELECT count(*) FROM outbox_messages)`).Scan(&state.counts[0], &state.counts[1], &state.counts[2], &state.counts[3]); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := observe()
	if before.generation.Checkpoint != granted.Checkpoint {
		t.Fatal("source withdrawal unexpectedly advanced the directory checkpoint")
	}
	request := ssopg.DirectoryRetainedRoleInventoryDriftRequest{GenerationID: generation.ID, ProviderID: provider,
		MappingVersion: mappingVersion, PredecessorCheckpoint: granted.Checkpoint, Limit: 1}
	if report, err := ordinary.ObserveRetainedInventoryDrift(ctx, request); !errors.Is(err, sso.ErrForbidden) || !reflect.DeepEqual(report, ssopg.DirectoryRetainedRoleInventoryDrift{}) {
		t.Fatal("target-known role permission disclosed the retained inventory", err)
	}
	want := ssopg.DirectoryRetainedRoleInventoryDrift{Complete: true, Roles: []ssopg.DirectoryRetainedRoleInventoryDriftEntry{{
		Retained: retained.Entries[0], User: scimpg.DirectoryUserObservation{State: scimpg.DirectoryMembershipUserActive, Revision: user.ETag},
		Drift: ssopg.DirectoryGroupRoleDrift{Kind: ssopg.DirectoryGroupRoleDriftUnexpected, Source: scimpg.DirectoryGroupEdgeAbsent},
	}}}
	report, err := inspector.ObserveRetainedInventoryDrift(ctx, request)
	if err != nil || !reflect.DeepEqual(report, want) {
		t.Fatal("Reference did not discover the exact historical retained role and explicit-source Unexpected drift without IDs", err)
	}
	if after := observe(); !reflect.DeepEqual(after, before) {
		t.Fatal("retained inventory inspection changed checkpoint, exact grant, independent local access, receipts, audit or events")
	}
	if discoveredRoleWithdrawal || pagedRoleWithdrawal {
		status := func() ssopg.DirectorySyncGeneration {
			current, err := admin.Status(ctx, generation.ID)
			if err != nil {
				t.Fatal(err)
			}
			return current
		}
		if pagedRoleWithdrawal {
			proveReferencePagedDiscoveredRoleWithdrawal(t, ctx, f, c, deps, workerConfigs, source, mapping, generation,
				granted.Checkpoint, retained.Entries[0], organizations, human, status)
		} else {
			proveReferenceDiscoveredRoleWithdrawal(t, ctx, f, c, deps, workerConfigs, source, mapping, generation,
				granted.Checkpoint, retained.Entries[0], organizations, human, status)
		}
	}
}
