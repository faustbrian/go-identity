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

type referenceRetainedMemberInventoryPolicy struct {
	referenceDirectoryPolicy
	generation identity.CommandID
}

func (p referenceRetainedMemberInventoryPolicy) ObserveDirectoryGroupAuthorization(ctx context.Context, d authorization.DecisionContext, version uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	if d.Request.Action != "identity.sso.directory-sync-inspect-retained-member-inventory-drift" {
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

// Run only after the unchanged original Group journey and its effect assertions.
func proveReferenceMemberInventoryInstallation(t *testing.T, ctx context.Context, f liveStores,
	serverConfig reference.ReferenceConfig, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	workerConfigs []deliverypg.WorkerConfig, original reference.FeatureSet, human organizationTestHuman, groupWithdrawal, pagedGroupWithdrawal bool,
	retainedPass func(reference.StoreConfiguration, referenceDirectorySourcePassRetainedWithdrawalFixture)) {
	t.Helper()
	if c.EnterpriseOIDC != nil || c.EnterpriseOAuth2 != nil || c.EnterpriseSAML != nil ||
		c.DirectorySync.GroupSource.Apply != nil || c.DirectorySync.GroupSource.Roles != nil || c.DirectorySync.GroupSource.Mixed != nil {
		t.Fatal("member inventory witness must begin with the ordinary role-free Group profile")
	}
	c.Migrations = &reference.MigrationApplyPolicy{TenantID: "deployment", ActorID: "operator", LookupKey: [32]byte{8}, LockTimeout: time.Second, CleanupTimeout: time.Second}
	directoryHTTP := c.HTTPDirectorySync
	c.HTTPDirectorySync = nil
	modules := []reference.ModuleID{"identity/postgres", "organization/postgres", "sso/postgres"}
	closeStores := func(stores reference.StoreSet) {
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := stores.Close(cleanup); err != nil {
				t.Error(err)
			}
		})
	}
	ordinary, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal(err)
	}
	closeStores(ordinary)
	defaultPlan, err := ordinary.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if err != nil || len(defaultPlan.Plan.Steps) != 0 {
		t.Fatal("ordinary Group profile gained optional inventory history", err)
	}
	var legacyBefore string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(p)::text FROM sso_providers.providers p WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
		otpTenant, referenceDirectoryOrganization, referenceDirectoryProvider).Scan(&legacyBefore); err != nil {
		t.Fatal(err)
	}
	// Select the existing native domain owner, not its HTTP transport or sign-in.
	c.SSOProviderEnable = &reference.SSOProviderEnableConfiguration{TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization,
		PolicyID: "reference-member-source-enable", KeyReference: "issue-envelope", Authorization: referenceEnterpriseOIDCPolicy{}}
	c.HTTPSSOProviderEnable = nil
	compose := func(phase reference.DirectoryMemberInventorySchema) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		stores, err := reference.ComposeStoresWithDirectoryMemberInventory(c, deps, phase)
		if err != nil {
			t.Fatal("compose explicit role-free member source profile", err)
		}
		closeStores(stores)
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
		return stores, features
	}
	expand, preparation := compose(reference.DirectoryMemberInventoryExpand)
	expansion := applyRequest(t, ctx, expand, modules)
	expansion.CommandID, expansion.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "member-inventory-expand")
	if len(expansion.Plan.Steps) == 0 {
		t.Fatal("member source expansion did not select its real forward history")
	}
	if result, err := expand.ReferenceMigrationApply(ctx, expansion); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply member source expansion through Reference", err)
	}
	if err := preparation.Initialize(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("expansion enabled feature traffic", err)
	}
	validated, features := compose(reference.DirectoryMemberInventoryValidate)
	validation := applyRequest(t, ctx, validated, modules)
	validation.CommandID, validation.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "member-inventory-validate")
	if len(validation.Plan.Steps) == 0 {
		t.Fatal("member source validation lost its separately committed expansion")
	}
	if result, err := validated.ReferenceMigrationApply(ctx, validation); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply member source validation through Reference", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if worker, err := features.DirectoryGroupApply(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("schema selection without explicit Apply exposed a Group worker", err)
	}
	server, err := reference.NewServer(serverConfig, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range server.OpenAPI().Operations() {
		switch operation.Record.OperationID {
		case "identity.sso.signin-start", "identity.sso.oidc-callback", "identity.sso.saml-start", "identity.sso.provider.enable", "identity.sso.provider.register-oidc":
			t.Fatal("native-only member profile exposed an unrelated HTTP operation", operation.Record.OperationID)
		}
	}
	provider, version, mapping := prepareReferenceMemberInventoryProvider(t, ctx, f, c, deps, original, human)
	if retainedPass != nil {
		proveReferenceRetainedMemberInventory(t, ctx, f, c, deps, workerConfigs, original, human, provider, version, mapping, false, false,
			func(config reference.StoreConfiguration, fixture referenceDirectorySourcePassRetainedWithdrawalFixture) {
				config.HTTPDirectorySync = directoryHTTP
				retainedPass(config, fixture)
			})
	} else {
		proveReferenceRetainedMemberInventory(t, ctx, f, c, deps, workerConfigs, original, human, provider, version, mapping, groupWithdrawal, pagedGroupWithdrawal, nil)
	}
	var legacyAfter string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(p)::text FROM sso_providers.providers p WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
		otpTenant, referenceDirectoryOrganization, referenceDirectoryProvider).Scan(&legacyAfter); err != nil || legacyAfter != legacyBefore {
		t.Fatal("member proof changed the existing enabled provider", err)
	}
	var legacyProjection bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3)`,
		otpTenant, referenceDirectoryOrganization, referenceDirectoryProvider).Scan(&legacyProjection); err != nil || legacyProjection {
		t.Fatal("member profile fabricated an existing provider projection", err)
	}
}

func prepareReferenceMemberInventoryProvider(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, original reference.FeatureSet,
	human organizationTestHuman) (sso.ProviderID, uint64, uint64) {
	t.Helper()
	// This is the existing enforcement fixture's genuine bearer and native
	// provider setup, not a seeded session, source-row insert or projector call.
	ownerFixture := referenceEnforcementAdminFixture{configuration: c, owner: human.user}
	bearer := ownerFixture.enforcementProviderBearer(t, ctx, f, original)
	native := c.Session.Native
	sessionValidation := native.Validation
	sessionValidation.Clock = native.Execution.Clock
	sessions, err := sessionpg.NewSessionService(f.pool, sessionpg.SessionServiceConfig{Repository: native.Execution.Repository,
		Profile: c.PasswordSignin.Native.Profile, Validation: sessionValidation})
	if err != nil {
		t.Fatal(err)
	}
	organizations, err := organizationpg.NewRepository(f.pool, c.Organization.Repository)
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
	policy := referenceEnforcementProvisionPolicy{owner: human.user, org: referenceDirectoryOrganization}
	query := c.OTP.RequestKeys.Policy
	query.Authorization = policy
	coordinator := c.OTP.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	keys := c.PasswordSignup.Native.RequestKeys
	keys.Policy = query
	providerOwner, err := ssopg.NewProviderService(f.pool, ssopg.ProviderServiceConfig{Clock: native.Execution.Clock,
		MaximumDuration: 4 * time.Second, Sessions: sessions, Session: native.Execution.Repository,
		Profile: c.PasswordSignin.Native.Profile, LookupKeys: map[uint32]session.DigestKey{
			enterpriseLookupVersion(t, sessionValidation.LookupKeys[0]): sessionValidation.LookupKeys[0]}, Organizations: organizations,
		Authorization: policy, PolicyID: "reference-directory-member-provider", PolicyVersion: 9, Counters: counters,
		RequestKeys: keys, Coordinator: coordinator, Envelope: crypto, KeyReference: "issue-envelope"},
		organization.Authentication{TenantID: otpTenant, Bearer: bearer}, "127.0.0.1")
	if err != nil {
		t.Fatal("compose the existing real provider owner for the signed-in organization owner", err)
	}
	const issuer = "https://directory-member-projection-idp.example.invalid"
	metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: issuer,
		AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys"})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := providerOwner.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: referenceDirectoryOrganization,
		CommandID: enterpriseCommand(t), Issuer: issuer, StaticMetadata: metadata, Mapping: mapping,
		Domains: []string{"directory-member-projection.example.invalid"}, IdempotencyKey: enterpriseKey(t, "directory-member-new-provider")})
	if err != nil || registered.Provider.ID == "" || registered.Provider.Enabled || registered.Provider.Version != 1 {
		t.Fatal("the real native owner did not register a new disabled v1 provider", err)
	}
	var exactProjection bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)=1 AND bool_and(
 s.generation=p.metadata_version AND s.mapping_version=COALESCE(p.metadata_mapping_version,p.mapping_version) AND
 s.generation=1 AND s.mapping_version=1 AND s.active=p.enabled AND NOT s.active AND s.deletion_cascade_id IS NULL)
 FROM organization.provider_role_sources s JOIN sso_providers.providers p USING(tenant_id,organization_id,provider_id)
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.provider_id=$3`,
		otpTenant, referenceDirectoryOrganization, string(registered.Provider.ID)).Scan(&exactProjection); err != nil || !exactProjection {
		t.Fatal("native registration did not commit its exact authoritative inactive source and default deletion fence", err)
	}

	currentOrganizationVersion := func() uint64 {
		t.Helper()
		authority, err := organizations.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{
			TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization,
		})
		if err != nil {
			t.Fatal("read the exact native organization version before each domain command", err)
		}
		return authority.Version
	}
	ownerFixture.organization = referenceDirectoryOrganization
	ownerFixture.activation = &referenceEnforcementActivationFixture{domain: "directory-member-projection.example.invalid"}
	// The shared proof helper builds a domain-only native contributor. Match
	// its service Core without changing the live directory team/role profile.
	domainProofFixture := ownerFixture
	domainProofOrganization := *ownerFixture.configuration.Organization
	domainProofOrganization.Core.Teams = organization.TeamConfig{}
	domainProofOrganization.Core.DynamicRoles = organization.DynamicRoleConfig{}
	domainProofFixture.configuration.Organization = &domainProofOrganization
	proof := domainProofFixture.enforcementDomainProof(t, ctx, f, bearer, policy, currentOrganizationVersion)
	providerOwner, err = providerOwner.ForOrganization(referenceDirectoryOrganization)
	if err != nil {
		t.Fatal(err)
	}
	credentialPolicy := referenceEnterpriseOIDCPolicy{}
	credentials, err := ssopg.NewProviderCredentialsService(providerOwner, ssopg.ProviderCredentialsConfig{
		Authorization: credentialPolicy, IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := sso.CredentialReferenceContext{TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization, ProviderID: string(registered.Provider.ID),
		Protocol: "oidc", Purpose: "client-secret", Generation: 1, ProviderVersion: 1, Audience: "identity.sso.provider.credentials-rotate",
		EnvelopeKeyID: "issue-envelope", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	clientSecret, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := clientSecret.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(secret)
	defer clear(plain)
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: "issue-envelope", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	credential, err := sso.NewEncryptedCredentialReference(ctx, crypto, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := credentials.ProviderCredentialsRotate(ctx, sso.ProviderCredentialsRotateRequest{CommandID: enterpriseCommand(t),
		ProviderID: string(registered.Provider.ID), ExpectedVersion: 1, CredentialReference: credential, OverlapPolicy: sso.NewNoCredentialOverlapPolicy()})
	if err != nil || rotated.Version != 2 {
		t.Fatal("the real credential owner did not install the new provider's encrypted credential", err)
	}
	providerOwner, err = providerOwner.WithProviderEnableAuthorization(credentialPolicy)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := providerOwner.ObserveProviderCredentialCheckpoint(ctx, string(registered.Provider.ID), 2)
	if err != nil {
		t.Fatal(err)
	}
	enabled, err := providerOwner.ProviderEnable(ctx, sso.ProviderEnableRequest{ProviderID: string(registered.Provider.ID), ExpectedVersion: 2,
		DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(proof), ProofVersion: proof.ProofVersion},
		CredentialCheckpoint:  checkpoint, IdempotencyKey: enterpriseKey(t, "directory-member-enable-new-provider")})
	if err != nil || enabled.Provider.ID != registered.Provider.ID || !enabled.Provider.Enabled || enabled.Provider.Version != 3 {
		t.Fatal("native enablement did not activate only the new provider using its real current proofs", err)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)=1 AND bool_and(
 s.generation=p.metadata_version AND s.mapping_version=COALESCE(p.metadata_mapping_version,p.mapping_version) AND
 s.generation=3 AND s.mapping_version=1 AND s.active AND p.enabled AND s.deletion_cascade_id IS NULL)
 FROM organization.provider_role_sources s JOIN sso_providers.providers p USING(tenant_id,organization_id,provider_id)
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.provider_id=$3`,
		otpTenant, referenceDirectoryOrganization, string(registered.Provider.ID)).Scan(&exactProjection); err != nil || !exactProjection {
		t.Fatal("native enablement did not commit the exact active provider-source authority", err)
	}
	inventory, err := organizations.ObserveDirectoryTeamInventory(ctx, organizationpg.DirectoryTeamInventoryScope{
		TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization, ProviderID: organization.ID(registered.Provider.ID),
		ConnectionID: referenceDirectoryConnection, SourceGeneration: 3, MappingVersion: 1,
	}, 1)
	if err != nil || !inventory.Complete || len(inventory.Entries) != 0 {
		t.Fatal("the actual inventory owner did not admit the new provider's exact active source", err)
	}
	return sso.ProviderID(enabled.Provider.ID), enabled.Provider.Version, 1
}

func proveReferenceRetainedMemberInventory(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig,
	original reference.FeatureSet, human organizationTestHuman, provider sso.ProviderID, providerVersion, mappingVersion uint64, groupWithdrawal, pagedGroupWithdrawal bool,
	retainedPass func(reference.StoreConfiguration, referenceDirectorySourcePassRetainedWithdrawalFixture)) {
	t.Helper()
	const connection = "reference-member-inventory-source"
	policy := referenceDirectoryPolicy{}
	source := newReferenceDirectorySCIMSource(t, f.pool, deps.EnvelopeKeys.(*keyring.Provider), scim.Scope{
		TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization, ProviderID: string(provider), ConnectionID: connection,
	}, referenceDirectorySCIMPolicy{}, 9, c.OTP.Store.GlobalAuthorityID)
	// The original Group journey bootstrapped this tenant-wide service account.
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
		IdempotencyKey: "reference-member-inventory-user", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"MemberInventoryUser","active":true}`)})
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
		"displayName": "Member inventory direct group", "members": []map[string]string{{"type": "User", "value": resource}}})
	if err != nil {
		t.Fatal(err)
	}
	group, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupCreate, Credential: source.bearer, ContentType: "application/scim+json",
		IdempotencyKey: "reference-member-inventory-group", Body: body})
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
		IdempotencyKey: enterpriseKey(t, "member-inventory-member"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), UserID: target, Role: organization.RoleMember, CorrelationID: "member-inventory-member"}, "127.0.0.1"))
	teamSubject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}

	team := organization.ID(teamSubject)
	committed(port.CreateTeam(ctx, organization.CreateTeamOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "member-inventory-team"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), TeamID: team, Name: "Member inventory readers", CorrelationID: "member-inventory-team"}, "127.0.0.1"))
	committed(port.AddTeamMember(ctx, organization.AddTeamMemberOperationRequest{Authentication: human.auth,
		IdempotencyKey: enterpriseKey(t, "member-inventory-local-team"), OrganizationID: referenceDirectoryOrganization,
		OrganizationVersion: epoch(), TeamID: team, TeamVersion: 1, UserID: target, OrganizationMemberVersion: 1,
		CorrelationID: "member-inventory-local-team"}, "127.0.0.1"))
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
		MappingVersion: mappingVersion, Mode: ssopg.DirectorySyncApply, Key: enterpriseKey(t, "member-inventory-generation")})
	if err != nil || started.Generation.State != ssopg.DirectorySyncRunning || started.Generation.Checkpoint == ([32]byte{}) ||
		started.Generation.Provider != provider || started.Generation.ProviderVersion != providerVersion || started.Generation.MappingVersion != mappingVersion {
		t.Fatal("start a fresh native running generation on the exact NEW source", err)
	}
	generation := started.Generation

	mapping := scimorganization.DirectoryMappingConfig{
		TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization, ProviderID: provider, ConnectionID: connection, MappingVersion: mappingVersion,
		Groups:  []scimorganization.DirectoryGroupTeamMapping{{GroupID: groupID, TeamID: team}},
		Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: resource, UserID: target}},
	}
	bind := func(authorization ssopg.DirectorySyncGroupAuthorization) *reference.DirectoryGroupApplyService {
		t.Helper()
		selected, directory := c, *c.DirectorySync
		directory.ConnectionID, directory.RequireSCIMSourceForStart, directory.ManagedSCIMStartSource = connection, false, nil
		directory.GroupSource = &reference.DirectoryGroupSourceConfiguration{SCIM: source.config, MaximumMembers: scim.DefaultGroupMembers,
			Apply: &reference.DirectoryGroupApplyConfiguration{Mapping: mapping, Authorization: policy, ApplyAuthorization: authorization}}
		selected.DirectorySync, selected.HTTPDirectorySync = &directory, nil
		stores, err := reference.ComposeStoresWithDirectoryMemberInventory(selected, deps, reference.DirectoryMemberInventoryValidate)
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
		worker, err := features.DirectoryGroupApply()
		if err != nil {
			t.Fatal(err)
		}
		return worker
	}
	ordinary := bind(policy)
	inspector := bind(referenceRetainedMemberInventoryPolicy{generation: generation.ID})
	delta, err := sso.NewDirectoryGroupMembershipDelta(commandIDForReference(t), groupID, resource, sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	granted, err := ordinary.Apply(ctx, ssopg.DirectoryGroupApplyRequest{GenerationID: generation.ID, ProviderID: provider,
		MappingVersion: mappingVersion, PredecessorCheckpoint: generation.Checkpoint, Deltas: []sso.DirectoryDelta{delta}})
	if err != nil || len(granted.ChildOutcomes) != 1 || granted.ChildOutcomes[0].Outcome != identity.CommitOutcomeCommitted ||
		granted.ChildOutcomes[0].Binding.UserID != target || granted.ChildOutcomes[0].Binding.ActorID != referenceDirectorySCIMActor ||
		granted.Checkpoint == generation.Checkpoint {
		t.Fatal("ordinary selected Reference Group Apply did not establish its genuine member grant and successor", err)
	}
	scope := organizationpg.DirectoryTeamInventoryScope{TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization,
		ProviderID: organization.ID(provider), ConnectionID: connection, SourceGeneration: providerVersion, MappingVersion: mappingVersion}
	retained, err := organizations.ObserveDirectoryTeamMemberInventory(ctx, scope, 1)
	if err != nil || !retained.Complete || len(retained.Entries) != 1 {
		t.Fatal("read ordinary Apply's retained member evidence", err)
	}
	entry := retained.Entries[0]
	if entry.Parent.Scope.GroupID != organization.ID(groupID) || entry.Parent.Scope.TeamID != team || entry.Parent.Scope.UserID != target ||
		!entry.Parent.Active || entry.Parent.Version != 1 || entry.Parent.MemberVersion != 1 ||
		entry.Parent.RetainedGrantVersion != 0 || entry.Parent.Retained.RoleID != "" ||
		entry.Source.Scope != entry.Parent.Scope || entry.Source.MemberResourceID != organization.ID(resource) ||
		entry.Source.ProviderVersion != providerVersion || entry.Source.MappingVersion != mappingVersion || entry.Source.ConnectionVersion != 1 {
		t.Fatal("ordinary member writer failed to retain exact real source provenance without a role")
	}
	observeAccess := func() organizationpg.DirectoryTeamMembershipObservation {
		t.Helper()
		access, err := organizations.ObserveDirectoryTeamMembership(ctx, entry.Parent.Scope)
		if err != nil || !access.Local || !access.Source || access.Version != 1 || access.MemberVersion != 1 {
			t.Fatal("read independent ordinary local team access and the exact attributed member grant", err)
		}
		return access
	}
	snapshot := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
   'parents',(SELECT jsonb_agg(to_jsonb(g) ORDER BY group_id,team_id,user_id) FROM organization.directory_team_grants g),
   'member_sources',(SELECT jsonb_agg(to_jsonb(m) ORDER BY group_id,team_id,user_id) FROM organization.directory_team_member_sources m),
   'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY group_id,team_id,user_id) FROM organization.directory_team_role_grants r),
   'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
   'local_teams',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,team_id,user_id) FROM organization.team_memberships m),
   'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
   'providers',(SELECT jsonb_agg(to_jsonb(p) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources p),
   'generations',(SELECT jsonb_agg(to_jsonb(g) ORDER BY generation_id) FROM sso_providers.directory_sync_generations g),
   'commands',(SELECT count(*) FROM identity.commands),'claims',(SELECT count(*) FROM identity.identity_command_id_claims),
   'audits',(SELECT count(*) FROM audit.records),'outbox',(SELECT count(*) FROM outbox_messages))::text`).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	request := ssopg.DirectoryRetainedMemberInventoryDriftRequest{GenerationID: generation.ID, ProviderID: provider,
		MappingVersion: mappingVersion, PredecessorCheckpoint: granted.Checkpoint, Limit: 1}
	accessBefore := observeAccess()
	for _, withdrawn := range []bool{false, true} {
		if withdrawn {
			response, err := source.groups.Execute(ctx, scim.Request{Operation: scim.GroupReplace, Credential: source.bearer, ContentType: "application/scim+json",
				ResourceID: groupID, IfMatch: group.ETag, IdempotencyKey: "member-inventory-direct-withdrawal",
				Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Member inventory direct group","members":[]}`)})
			if err != nil || response.Status != http.StatusOK {
				t.Fatal("withdraw the genuine direct Group edge through its owner", err)
			}
		}
		current, err := admin.Status(ctx, generation.ID)
		if err != nil || current.Checkpoint != granted.Checkpoint {
			t.Fatal("source withdrawal changed directory checkpoint", err)
		}
		before := snapshot()
		if denied, err := ordinary.ObserveRetainedMemberInventoryDrift(ctx, request); !errors.Is(err, sso.ErrForbidden) ||
			!reflect.DeepEqual(denied, ssopg.DirectoryRetainedMemberInventoryDrift{}) {
			t.Fatal("ordinary target-known Group authorization disclosed retained member inventory", err)
		}
		kind, state := scimorganization.DirectoryMembershipDriftInSync, scimpg.DirectoryGroupEdgePresent
		if withdrawn {
			kind, state = scimorganization.DirectoryMembershipDriftUnexpectedSourceGrant, scimpg.DirectoryGroupEdgeAbsent
		}
		want := ssopg.DirectoryRetainedMemberInventoryDrift{Complete: true, Memberships: []ssopg.DirectoryRetainedMemberInventoryDriftEntry{{
			Retained: entry, User: scimpg.DirectoryUserObservation{State: scimpg.DirectoryMembershipUserActive, Revision: user.ETag}, Source: state,
			Drift: scimorganization.DirectoryMembershipDrift{Kind: kind, LocalGrant: true},
		}}}
		report, err := inspector.ObserveRetainedMemberInventoryDrift(ctx, request)
		if err != nil || !reflect.DeepEqual(report, want) {
			t.Fatal("ID-free Reference member preview lost exact historical provenance or explicit source drift", err)
		}
		if snapshot() != before || observeAccess() != accessBefore {
			t.Fatal("member preview changed checkpoint, exact grant, independent local access, receipts, claims, audit or events")
		}
	}
	if retainedPass != nil {
		fixture := prepareReferenceDirectorySourcePassRetainedWithdrawal(t, ctx, c, deps, workerConfigs, source,
			mapping, generation, granted.Checkpoint, entry, organizations, admin)
		retainedPass(c, fixture)
	} else if pagedGroupWithdrawal {
		proveReferencePagedGroupWithdrawal(t, ctx, f, c, deps, workerConfigs, source, mapping, generation, granted.Checkpoint, entry, organizations, admin, human)
	} else if groupWithdrawal {
		proveReferenceDiscoveredGroupWithdrawal(t, ctx, f, c, deps, workerConfigs, source, mapping, generation, granted.Checkpoint, entry, organizations, admin, human)
	}
}
