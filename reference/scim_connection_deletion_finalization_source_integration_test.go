//go:build integration

package reference_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresSCIMConnectionDeletionFinalizationActualConsumersHTTPS(t *testing.T) {
	journey := newReferenceSCIMFinalizationJourney(t, referenceSCIMFinalizationOnly)
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		scimManagedRead: true, scimManagedCreate: true, scimManagedConnectionDelete: true,
		scimManagedUsersList: true, scimManagedUsersGet: true, scimManagedUsersCreate: true,
		scimFinalization: journey,
	})
}

type referenceSCIMFinalizationSourcePolicy struct {
	human organizationTestHuman
	scope scimpg.ConnectionDeletionBulkScope
}

func (p *referenceSCIMFinalizationSourcePolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	r := d.Request
	outcome := authorization.Deny
	if d.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser &&
		r.Subject.ID == authorization.SubjectID(p.human.user) {
		switch r.Action {
		case "org:sso-write", "org:sso-read", "org:scim-read", "org:scim-write":
			if r.Resource.Type == "organization" && r.Resource.ID == referenceDirectoryOrganization {
				outcome = authorization.Allow
			}
		default:
			action := strings.TrimSuffix(string(r.Action), ".recover")
			switch action {
			case "identity.sso.provider.register-oidc", "identity.sso.directory-sync-scim-deletion-acknowledge",
				"identity.scim.connection-delete.scim-ack", "identity.scim.connection-delete.settle":
				if r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.human.user) ||
					r.Resource.Type == "identity.request-admission" && r.Resource.ID == authorization.ResourceID(action) {
					outcome = authorization.Allow
				}
			}
		}
	}
	return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
}

func (p *referenceSCIMFinalizationSourcePolicy) ObserveDirectorySyncAuthorization(ctx context.Context, d authorization.DecisionContext, version uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	decision, err := p.Decide(ctx, d)
	return ssopg.ProviderUpdateAuthorizationEvidence{Context: d.Clone(), Decision: decision,
		ActorAuthorizationVersion: version, ValidUntil: d.Request.Environment.Time.Add(15 * time.Second)}, err
}

// referenceSCIMFinalizationFollowUp selects what the terminal phase does
// after the original connection's finalization.
type referenceSCIMFinalizationFollowUp uint8

const (
	// referenceSCIMFinalizationOnly ends with the finalization.
	referenceSCIMFinalizationOnly referenceSCIMFinalizationFollowUp = iota
	// referenceSCIMFinalizationOrganizationDeletion deletes the organization
	// over HTTPS and has the reconciler cascade its remaining connections.
	referenceSCIMFinalizationOrganizationDeletion
	// referenceSCIMFinalizationUnmanagedRetirement selects the cascade over
	// SSO retirement storage installed outside the Reference history.
	referenceSCIMFinalizationUnmanagedRetirement
	// referenceSCIMFinalizationOrganizationDeletionInterrupted deletes the
	// organization, losing the reply to the first SSO retirement commit in
	// a first reconcile pass that the next pass resumes.
	referenceSCIMFinalizationOrganizationDeletionInterrupted
	// referenceSCIMFinalizationOrganizationDeletionHeld places the legal
	// hold on the organization after its deletion is admitted.
	referenceSCIMFinalizationOrganizationDeletionHeld
)

// deletesOrganization reports whether the follow-up deletes the
// organization over HTTPS.
func (f referenceSCIMFinalizationFollowUp) deletesOrganization() bool {
	return f == referenceSCIMFinalizationOrganizationDeletion || f == referenceSCIMFinalizationOrganizationDeletionInterrupted ||
		f == referenceSCIMFinalizationOrganizationDeletionHeld
}

func newReferenceSCIMFinalizationJourney(t *testing.T, followUp referenceSCIMFinalizationFollowUp) *referenceSCIMFinalizationJourney {
	t.Helper()
	var deps reference.ReferenceDependencies
	var provider *ssopg.ProviderService
	var policy *referenceSCIMFinalizationSourcePolicy
	journey := &referenceSCIMFinalizationJourney{}
	journey.configure = func(t *testing.T, c *reference.StoreConfiguration, selected reference.ReferenceDependencies, origin string) {
		t.Helper()
		deps = selected
		journey.deps = selected
		if c.DirectorySync == nil || c.HTTPManagedSCIMCreate == nil || c.SCIMBulk != nil {
			t.Fatal("terminal journey requires native directory history and managed connection owners, without public Bulk")
		}
		c.HTTPDirectorySync = nil
		c.SCIMDeletionHistory = reference.SCIMDeletionHistoryPrepare
		if followUp != referenceSCIMFinalizationOnly {
			// After every SCIM owner, so the deletion manifest names scim. The
			// SCIM graph composes no organization routes; select only the
			// lifecycle and deletion ones. Managed Create then shares their
			// administrative rate, under its own namespace and key.
			admin := c.HTTPManagedSCIMCreate.AdminRate
			if c.HTTPOrganization != nil || admin == nil {
				t.Fatal("the SCIM graph unexpectedly selected organization routes")
			}
			c.HTTPManagedSCIMCreate.AdminRate = nil
			c.HTTPOrganization = &reference.HTTPOrganizationConfiguration{
				SafeNamespace: "reference-organization-deletion-safe", EmergencyMaximumKeys: 64,
				Degraded:        func(ctx context.Context, _ identityhttp.SafeRateEvent) error { return ctx.Err() },
				SecretNamespace: "reference-organization-deletion-secret", SecretKey: [32]byte{0xd3},
				AdminNamespace: admin.Namespace, AdminKey: admin.Key, Denied: admin.Denied,
			}
			configureReferenceOrganizationLifecycle(t, c, origin)
			configureReferenceOrganizationDeletion(t, c)
			journey.organizationLifecycle = true
		}
	}
	journey.providers = func(t *testing.T, ctx context.Context, c reference.StoreConfiguration, source referenceDirectorySCIMSource, human organizationTestHuman) [2]string {
		t.Helper()
		policy = &referenceSCIMFinalizationSourcePolicy{human: human}
		providerHuman := human
		providerHuman.auth = referenceSCIMFinalizationBearer(t, ctx, c, deps, human.user)
		provider = newReferenceSCIMFinalizationProvider(t, ctx, c, deps, providerHuman, policy)
		var ids [2]string
		for index, label := range []string{"target", "sibling"} {
			issuer := "https://reference-scim-finalization-" + label + ".example"
			metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{
				Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys",
			})
			if err != nil {
				failReferenceSCIMFinalizationStep(t, "construct native OIDC static metadata", err)
			}
			mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
			if err != nil {
				failReferenceSCIMFinalizationStep(t, "construct native provider attribute mapping", err)
			}
			command, err := identity.NewCommandID()
			if err != nil {
				failReferenceSCIMFinalizationStep(t, "allocate native provider command", err)
			}
			registered, err := provider.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{
				CommandID: command, OrganizationID: string(source.config.Scope.OrganizationID), Issuer: issuer,
				StaticMetadata: metadata, Mapping: mapping, Domains: []string{"scim-finalization-" + label + ".example"},
				IdempotencyKey: referenceSCIMFinalizationKey(t, "register-"+label),
			})
			if err != nil || registered.Completion.Outcome != identity.CommitOutcomeCommitted || registered.Provider.ID == "" ||
				registered.Provider.Version != 1 || registered.Provider.Enabled {
				t.Fatal("register the actual native disabled SSO provider before TLS managed Create", err)
			}
			ids[index] = registered.Provider.ID
		}
		return ids
	}
	journey.ssoProof = func(t *testing.T, ctx context.Context, c reference.StoreConfiguration, source referenceDirectorySCIMSource, human organizationTestHuman, scope scimpg.ConnectionDeletionBulkScope) identity.LifecycleAcknowledgementV1 {
		t.Helper()
		policy.scope = scope
		// Retirement belongs to SSO independently of the SCIM receiver history.
		namespace := "identity_sso_directory_sync_source_retirement"
		if followUp.deletesOrganization() {
			// The cascade's Reference history owns this storage: install its
			// first step under that history, which the terminal apply then
			// finds recorded.
			namespace = referenceOrganizationDeletionSCIMHistory
		}
		installReferenceSCIMFinalizationSSORetirement(t, ctx, source, namespace)
		native := referenceManagedUsersNative(t, c, source, referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate))
		managedSource, err := native.SelectDirectoryStartSource(scim.Scope{
			TenantID: scope.Connection.TenantID, OrganizationID: scope.Connection.OrganizationID,
			ProviderID: string(scope.Connection.ProviderID), ConnectionID: string(scope.Connection.ProviderConnectionID),
		})
		if err != nil {
			t.Fatal("select the exact TLS-created managed source through its actual owner", err)
		}
		selected, err := provider.ForOrganization(string(scope.Connection.OrganizationID))
		if err != nil {
			failReferenceSCIMFinalizationStep(t, "select real provider organization", err)
		}
		directory, err := selected.DirectorySync(string(scope.Connection.ProviderConnectionID), policy)
		if err != nil {
			t.Fatal("bind actual SSO administration to the original managed connection", err)
		}
		directory, err = directory.WithManagedSCIMSource(managedSource)
		if err != nil {
			failReferenceSCIMFinalizationStep(t, "select actual managed SCIM directory source", err)
		}
		return acknowledgeReferenceSCIMDeletionActualSSOSource(t, ctx, source, directory, scope)
	}
	journey.finish = func(t *testing.T, ctx context.Context, c reference.StoreConfiguration, source referenceDirectorySCIMSource,
		human organizationTestHuman, scope scimpg.ConnectionDeletionBulkScope, native *scimpg.ManagedConnectionService,
		hold uint64, features reference.FeatureSet, original []byte, replay func() []byte,
	) {
		t.Helper()
		finishReferenceSCIMFinalizationJourney(t, ctx, journey, followUp, c, source, human, scope, native, hold, policy, original, replay)
	}
	return journey
}

func finishReferenceSCIMFinalizationJourney(t *testing.T, ctx context.Context, journey *referenceSCIMFinalizationJourney,
	followUp referenceSCIMFinalizationFollowUp, c reference.StoreConfiguration, source referenceDirectorySCIMSource, human organizationTestHuman,
	scope scimpg.ConnectionDeletionBulkScope, native *scimpg.ManagedConnectionService, hold uint64,
	policy *referenceSCIMFinalizationSourcePolicy, original []byte, replay func() []byte,
) {
	t.Helper()
	if journey.bind == nil || hold != 1 || policy.scope != scope {
		t.Fatal("terminal journey lost its graph binder, exact original scope or explicit clear hold")
	}
	material := referenceSCIMFinalizationMaterialPolicy(policy, hold)
	selected, err := native.WithConnectionDeletionVerifierDisposition(material)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "select native verifier disposition", err)
	}
	if _, err := selected.DisposeConnectionDeletionVerifier(ctx, human.auth, scimpg.ConnectionDeletionVerifierDispositionRequest{
		Scope: scope, HoldRevision: hold,
	}, referenceSCIMFinalizationKey(t, "dispose-verifier")); err != nil {
		t.Fatal("dispose the actual retired managed credential verifier through its native owner", err)
	}
	cutover := c
	cutover.SCIMDeletionHistory = reference.SCIMDeletionHistoryCutover
	journey.bind(ctx, cutover)
	terminal := cutover
	terminal.SCIMDeletionHistory = reference.SCIMDeletionHistoryTerminal
	scimKey := referenceSCIMFinalizationEvidenceKey(t, 44, [32]byte{0x44, 0x46, 0x17})
	terminal.SCIMConnectionDeletionFinalization = &reference.SCIMConnectionDeletionFinalizationConfiguration{
		Native: referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate), Privacy: material, MaterialDisposition: material,
		SCIMCurrentVersion: 44, SCIMKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{44: scimKey},
		OrganizationCurrentVersion: 43, OrganizationKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{
			43: referenceSCIMFinalizationEvidenceKey(t, 43, [32]byte{0x43, 0x37, 0x55}),
		},
		SSOKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{
			42: referenceSCIMFinalizationEvidenceKey(t, 42, [32]byte{0x42, 0x28, 0x64}),
		},
		AuditCurrentVersion: 41, AuditKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{
			41: referenceSCIMFinalizationEvidenceKey(t, 41, [32]byte{0x41, 0x19, 0x73}),
		},
	}
	terminal.SCIMConnectionDeletionFinalization.Native.Authorization = policy
	if followUp != referenceSCIMFinalizationOnly {
		selectReferenceOrganizationDeletionSCIMCascade(t, &terminal, source)
	}
	if followUp == referenceSCIMFinalizationUnmanagedRetirement {
		proveReferenceOrganizationDeletionSCIMCascadeRefusesUnmanagedRetirement(t, ctx, cutover, terminal, journey.deps)
		return
	}
	features := journey.bind(ctx, terminal)
	proveReferenceSCIMConnectionDeletionFinalization(t, ctx, features, source, human,
		scimpg.ConnectionDeletionStandalonePreparationInventoryScope{Inventory: scope, HoldRevision: hold}, scimKey, original, replay)
	if followUp.deletesOrganization() {
		proveReferenceOrganizationDeletionSCIMCascade(t, ctx, journey, followUp, terminal, features, source, human)
	}
}

func referenceSCIMFinalizationEvidenceKey(t *testing.T, version uint32, material [32]byte) identity.LifecycleAcknowledgementEvidenceKey {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(version, material)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "construct native consumer evidence key", err)
	}
	return key
}

func referenceSCIMFinalizationMaterialPolicy(owner *referenceSCIMFinalizationSourcePolicy, hold uint64) authorization.Service {
	return referenceSCIMMappingFixturePolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if ctx.Err() != nil || d.Validate() != nil {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
		r, scope := d.Request, owner.scope
		allowed := d.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser &&
			r.Subject.ID == authorization.SubjectID(owner.human.user) && r.Resource.Type == "scim_connection" &&
			r.Resource.ID == authorization.ResourceID(scope.Connection.ProviderConnectionID)
		for name, want := range map[authorization.AttributeName]string{
			"scim.organization": string(scope.Connection.OrganizationID), "scim.provider": string(scope.Connection.ProviderID),
			"scim.cascade-id": string(scope.CascadeID), "scim.generation": strconv.FormatUint(scope.Generation, 10),
			"scim.aggregate-version": strconv.FormatUint(scope.AggregateVersion, 10), "scim.trigger-event": scope.TriggerEventID,
			"scim.hold-revision": strconv.FormatUint(hold, 10),
		} {
			got, present := r.Resource.Attributes[name].String()
			allowed = allowed && present && got == want
		}
		material, present := r.Resource.Attributes["scim.material"].String()
		allowed = allowed && present && ((r.Action == scimpg.ConnectionDeletionVerifierDispositionPermission && material == "credential-verifier") ||
			(r.Action == scimpg.ConnectionDeletionStandalonePreparationDispositionPermission && material == "standalone-patch-preparation"))
		outcome := authorization.Deny
		if allowed {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
	})
}

func newReferenceSCIMFinalizationProvider(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	human organizationTestHuman, policy *referenceSCIMFinalizationSourcePolicy,
) *ssopg.ProviderService {
	t.Helper()
	organizations, err := organizationpg.NewRepository(deps.PostgreSQL, c.Organization.Repository)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "construct native organization reader", err)
	}
	validation, execution := c.Session.Native.Validation, c.Session.Native.Execution
	validation.Clock = execution.Clock
	sessions, err := sessionpg.NewSessionService(deps.PostgreSQL, sessionpg.SessionServiceConfig{
		Repository: execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation,
	})
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "construct native provider session reader", err)
	}
	lookup := make(map[uint32]session.DigestKey, len(validation.LookupKeys))
	for _, key := range validation.LookupKeys {
		lookup[enterpriseLookupVersion(t, key)] = key
	}
	counters, err := riskpg.NewRepository(c.Organization.Counters)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "construct native provider risk counters", err)
	}
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "construct native provider envelope service", err)
	}
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: execution.Clock, PolicyVersion: execution.PolicyVersion}
	keys, err := kernel.NewRequestKeyConfig("reference-scim-finalization-sso", [32]byte{0xb9, 0x73, 0x62}, query)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "construct native provider request-key configuration", err)
	}
	coordinator := c.OTP.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	provider, err := ssopg.NewProviderService(deps.PostgreSQL, ssopg.ProviderServiceConfig{
		Clock: execution.Clock, MaximumDuration: 4 * time.Second, Sessions: sessions, Session: execution.Repository,
		Profile: c.PasswordSignin.Native.Profile, LookupKeys: lookup, Organizations: organizations, Authorization: policy,
		PolicyID: "reference-scim-finalization-sso", PolicyVersion: execution.PolicyVersion,
		Counters: counters, RequestKeys: keys, Coordinator: coordinator, Envelope: crypto, KeyReference: "issue-envelope",
	}, human.auth, "127.0.0.1")
	if err != nil {
		t.Fatal("compose actual native SSO provider administration from the original Reference owners", err)
	}
	return provider
}

func referenceSCIMFinalizationBearer(t *testing.T, ctx context.Context, c reference.StoreConfiguration,
	deps reference.ReferenceDependencies, user identity.UserID,
) organization.Authentication {
	t.Helper()
	// Provider management deliberately rejects the original browser session's
	// synchronizer custody. Authenticate the same real owner through the native
	// bearer signin profile, without replacing the browser graph or its session.
	signin := *c.PasswordSignin
	signin.Native.Transport = password.BearerSignin
	signin.Native.CSRFKey, signin.Native.Issuance.Cookie = session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin = &signin, nil
	if c.Organization != nil && c.Organization.Lifecycle != nil {
		// The lifecycle's password proofs need the browser graph's
		// verification transport; this administrator graph needs neither.
		// Its organization routes were only those, so managed Create takes
		// back their administrative rate.
		selected, transport, create := *c.Organization, c.HTTPOrganization, *c.HTTPManagedSCIMCreate
		selected.Lifecycle, selected.Deletion = nil, nil
		create.AdminRate = &reference.ManagedSCIMCreateAdminConfiguration{Namespace: transport.AdminNamespace, Key: transport.AdminKey, Denied: transport.Denied}
		c.Organization, c.HTTPOrganization, c.HTTPManagedSCIMCreate = &selected, nil, &create
		c.PasswordVerification, c.HTTPPasswordVerification = nil, nil
	}
	features := composeReferenceSCIMFinalizationBearerGraph(t, ctx, c, deps, referenceSCIMFinalizationWorkerConfigs(c))
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize the existing native password-bearer graph for the actual SSO administrator", err)
	}
	caller := referenceAPIKeyBearer(t, ctx, features, c, c.PasswordSignin.PreAuth.Origin, user)
	return organization.Authentication{TenantID: caller.TenantID, Bearer: caller.Bearer}
}

// referenceSCIMFinalizationWorkerConfigs is the delivery worker scope every
// graph the journey composes runs, with the invitation provider's when it
// differs.
func referenceSCIMFinalizationWorkerConfigs(c reference.StoreConfiguration) []deliverypg.WorkerConfig {
	worker := deliverypg.WorkerConfig{ProviderConfigVersion: c.OTP.ProviderVersion, Scope: authorization.DecisionContext{
		PolicyRevision: 9, CorrelationID: "worker-correlation", Request: authorization.Request{
			Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "worker"},
			Action: "identity.delivery.process", Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "delivery-worker"},
		},
	}}
	workerConfigs := []deliverypg.WorkerConfig{worker}
	if c.Organization != nil && c.Organization.Invitations != nil && c.Organization.Invitations.ProviderVersion != worker.ProviderConfigVersion {
		invitationWorker := worker
		invitationWorker.ProviderConfigVersion = c.Organization.Invitations.ProviderVersion
		workerConfigs = append(workerConfigs, invitationWorker)
	}
	return workerConfigs
}

func composeReferenceSCIMFinalizationBearerGraph(t *testing.T, ctx context.Context, c reference.StoreConfiguration,
	deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig,
) reference.FeatureSet {
	t.Helper()
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "compose native bearer stores", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := stores.Close(cleanup); err != nil {
			t.Error("close native SSO bearer graph", err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "compose native bearer providers", err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, workerConfigs...)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "compose native bearer workers", err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "compose native bearer features", err)
	}
	return features
}

func failReferenceSCIMFinalizationStep(t *testing.T, step string, err error) {
	t.Helper()
	if invalid, ok := errors.AsType[identity.InvalidInputError](err); ok {
		t.Fatalf("%s: %T; field=%s", step, err, invalid.Field)
	}
	t.Fatalf("%s: %T: %v", step, err, err)
}

func installReferenceSCIMFinalizationSSORetirement(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource, namespace string) {
	t.Helper()
	db := stdlib.OpenDBFromPool(source.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "construct SSO retirement migration backend", err)
	}
	owned, err := backend.ForNamespace(namespace)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "select SSO retirement migration ledger", err)
	}
	runner, err := migrations.NewRunner(ssopg.DirectorySyncSourceRetirementMigrationSource{Version: 1}, owned)
	if err != nil {
		failReferenceSCIMFinalizationStep(t, "construct native SSO retirement migration runner", err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the actual independently owned SSO source-retirement history", err)
	}
}
