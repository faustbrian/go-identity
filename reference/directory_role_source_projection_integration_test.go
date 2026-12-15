//go:build integration

package reference_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func proveReferenceDirectoryRoleSourceInstallation(t *testing.T, ctx context.Context, f liveStores,
	serverConfig reference.ReferenceConfig, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	workerConfigs []deliverypg.WorkerConfig, original reference.FeatureSet, human organizationTestHuman, discoveredRoleWithdrawal, pagedRoleWithdrawal bool) {
	t.Helper()
	if c.EnterpriseOIDC != nil || c.EnterpriseOAuth2 != nil || c.EnterpriseSAML != nil {
		t.Fatal("directory source installation witness must not borrow enterprise sign-in")
	}
	var tenantHost string
	for _, entry := range serverConfig.HTTP.Network.TenantHosts {
		if entry.TenantID == otpTenant {
			tenantHost = entry.Host
			break
		}
	}
	if tenantHost == "" || len(serverConfig.HTTP.Network.PublicHosts) == 0 {
		t.Fatal("disabled-route witness needs recognized tenant and public hosts")
	}
	type disabledOperation struct{ id, method, path string }
	assertDisabled := func(server *reference.Server, routes ...disabledOperation) {
		t.Helper()
		// Use the real server request envelope and TLS peer, not an absolute
		// httptest RequestURI rejected before routing by network admission.
		network := httptest.NewTLSServer(server.Handler())
		defer network.Close()
		client := network.Client()
		defer client.CloseIdleConnections()
		client.Timeout = 5 * time.Second
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		call := func(method, path, host string) (*http.Response, []byte) {
			t.Helper()
			var body io.Reader
			if method == http.MethodPost {
				body = strings.NewReader("{}")
			}
			request, err := http.NewRequestWithContext(ctx, method, network.URL+path, body)
			if err != nil {
				t.Fatal("construct disabled-route TLS request", err)
			}
			request.Host = host
			if method == http.MethodPost {
				request.Header.Set("Origin", "https://"+host)
				request.Header.Set("Content-Type", "application/json")
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal("call selected directory graph over TLS", err)
			}
			payload, readErr := io.ReadAll(io.LimitReader(response.Body, 1025))
			closeErr := response.Body.Close()
			if readErr != nil || closeErr != nil || len(payload) > 1024 {
				t.Fatal("read bounded disabled-route TLS response", readErr, closeErr)
			}
			return response, payload
		}
		control, body := call(http.MethodGet, "/healthz", serverConfig.HTTP.Network.PublicHosts[0])
		if control.StatusCode != http.StatusOK || control.Header.Get("Content-Type") != "application/json" || string(body) != "{\"status\":\"alive\"}\n" || len(control.Cookies()) != 0 {
			t.Fatal("registered public control did not reach the selected directory router", control.StatusCode)
		}
		for _, route := range routes {
			for _, operation := range server.OpenAPI().Operations() {
				if operation.Record.OperationID == route.id {
					t.Fatal("directory profile advertised a disabled operation", route.id)
				}
			}
			response, payload := call(route.method, route.path, tenantHost)
			responseClass := "other"
			switch string(payload) {
			case "{\"error\":\"invalid_request\"}\n":
				responseClass = "invalid_request"
			case "{\"error\":\"not_found\"}\n":
				responseClass = "not_found"
			}
			if response.StatusCode != http.StatusNotFound || response.Header.Get("Content-Type") != "application/json" || responseClass != "not_found" || len(response.Cookies()) != 0 {
				t.Fatal("directory profile did not return route absence for a disabled operation", route.id, response.StatusCode, responseClass)
			}
		}
	}
	c.Migrations = &reference.MigrationApplyPolicy{TenantID: "deployment", ActorID: "operator", LookupKey: [32]byte{8}, LockTimeout: time.Second, CleanupTimeout: time.Second}
	c.HTTPDirectorySync = nil
	modules := []reference.ModuleID{"identity/postgres", "organization/postgres", "sso/postgres"}
	type predecessor struct {
		provider, teams, roles string
		enabled                bool
		version, mapping       string
	}
	observePredecessor := func() predecessor {
		t.Helper()
		var current predecessor
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT jsonb_agg(to_jsonb(h) ORDER BY version)::text FROM public.golib_migrations_identity_enterprise_oidc h WHERE version<=4),
 (SELECT jsonb_agg(to_jsonb(h) ORDER BY version)::text FROM public.golib_migrations_identity_organization_directory_grants h),
 (SELECT jsonb_agg(to_jsonb(h) ORDER BY version)::text FROM public.golib_migrations_identity_organization_directory_roles h),
 enabled,metadata_version::text,COALESCE(metadata_mapping_version,mapping_version)::text
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
			otpTenant, referenceDirectoryOrganization, referenceDirectoryProvider).Scan(&current.provider, &current.teams, &current.roles, &current.enabled, &current.version, &current.mapping); err != nil {
			t.Fatal("read the real installed directory predecessor", err)
		}
		return current
	}
	before := observePredecessor()
	if !before.enabled || before.version != "3" || before.mapping != "2" {
		t.Fatal("source profile witness lost the existing enabled directory-provider fixture")
	}
	var absent bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 to_regclass('identity.accounts') IS NULL AND
 to_regclass('organization.provider_role_sources') IS NULL AND
 to_regprocedure('sso_providers.project_provider_role_source_change()') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("ordinary Group-role Apply selected the optional provider-role source history", err)
	}
	ordinary, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal("compose the unchanged ordinary directory profile", err)
	}
	closeStores := func(stores reference.StoreSet) {
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := stores.Close(cleanup); err != nil {
				t.Error(err)
			}
		})
	}
	closeStores(ordinary)
	defaultPlan, err := ordinary.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if err != nil || len(defaultPlan.Plan.Steps) != 0 {
		t.Fatal("the installed ordinary profile acquired new source-history work", err)
	}
	compose := func(phase reference.DirectoryRoleInventorySchema) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		stores, err := reference.ComposeStoresWithDirectoryRoleInventory(c, deps, phase)
		if err != nil {
			t.Fatal("compose the explicit source profile without sign-in selection", err)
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
	cold, _ := compose(reference.DirectoryRoleInventoryValidate)
	if plan, err := cold.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules}); !errors.As(err, new(identity.ConflictError)) || len(plan.Plan.Steps) != 0 {
		t.Fatal("one Reference command could combine source expansion and validation", err)
	}
	expand, preparation := compose(reference.DirectoryRoleInventoryExpand)
	t.Log("plan source expansion with the canonical account prerequisite")
	expansion := applyRequest(t, ctx, expand, modules)
	expansion.CommandID, expansion.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "directory-source-expand")
	if len(expansion.Plan.Steps) != 7 {
		t.Fatal("source expansion did not append only account 2400, organization 1-3 and provider 5-7")
	}
	accountStep, providerVaultStep := -1, -1
	for i, step := range expansion.Plan.Steps {
		if step.Owner == "identity/postgres" && step.FromVersion == 0 && step.ToVersion == 2400 {
			accountStep = i
		}
		if step.Owner == "sso/postgres" && step.FromVersion == 5 && step.ToVersion == 6 {
			providerVaultStep = i
		}
	}
	if accountStep < 0 || providerVaultStep < 0 || accountStep >= providerVaultStep {
		t.Fatal("canonical account prerequisite must precede the native provider vault")
	}
	if result, err := expand.ReferenceMigrationApply(ctx, expansion); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the real source expansion through Reference's migration owner", err)
	}
	if err := preparation.Initialize(ctx); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("an expansion preparation graph enabled feature traffic", err)
	}
	assertSchema := func(validated bool) {
		t.Helper()
		var shape, actualValidation, noLegacyProjection bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='organization.provider_role_sources'::regclass AND attname='deletion_cascade_id' AND NOT attnotnull AND NOT attisdropped) AND
 EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='organization.provider_role_sources'::regclass AND tgname='organization_provider_role_source_deletion_guard' AND tgenabled='O' AND NOT tgisinternal) AND
 EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='sso_providers.providers'::regclass AND tgname='provider_role_source_change' AND tgenabled='O' AND NOT tgisinternal),
 (SELECT convalidated FROM pg_constraint WHERE conrelid='organization.provider_role_sources'::regclass AND conname='organization_provider_role_source_deletion_shape'),
 NOT EXISTS(SELECT 1 FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3)`,
			otpTenant, referenceDirectoryOrganization, referenceDirectoryProvider).Scan(&shape, &actualValidation, &noLegacyProjection); err != nil || !shape || actualValidation != validated || !noLegacyProjection {
			t.Fatal("selected schema lost its staged native guard or fabricated a legacy provider projection", err)
		}
		if after := observePredecessor(); after != before {
			t.Fatal("source installation rewrote a directory/provider predecessor or changed the enabled legacy provider")
		}
	}
	assertSchema(false)
	validated, features := compose(reference.DirectoryRoleInventoryValidate)
	t.Log("plan only source validation after expansion committed")
	validation := applyRequest(t, ctx, validated, modules)
	validation.CommandID, validation.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "directory-source-validate")
	if len(validation.Plan.Steps) != 1 || validation.Plan.Steps[0].Owner != "organization/postgres" || validation.Plan.Steps[0].FromVersion != 3 || validation.Plan.Steps[0].ToVersion != 4 {
		t.Fatal("validation did not retain the separately committed expansion predecessor")
	}
	if result, err := validated.ReferenceMigrationApply(ctx, validation); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply only the native source constraint validation", err)
	}
	assertSchema(true)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("validated schema could not initialize independently of legacy-provider adoption", err)
	}
	if worker, err := features.DirectoryGroupRoleApply(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retaining the validated migration history unexpectedly selected the role worker", err)
	}
	server, err := reference.NewServer(serverConfig, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	assertDisabled(server,
		disabledOperation{"identity.sso.signin-start", http.MethodPost, "/v1/sso/signin-start"},
		disabledOperation{"identity.sso.oidc-callback", http.MethodGet, "/sso/oidc/callback"},
		disabledOperation{"identity.sso.saml-start", http.MethodGet, "/saml2/" + referenceDirectoryProvider + "/login"})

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
		Authorization: policy, PolicyID: "reference-directory-source-provider", PolicyVersion: 9, Counters: counters,
		RequestKeys: keys, Coordinator: coordinator, Envelope: crypto, KeyReference: "issue-envelope"},
		organization.Authentication{TenantID: otpTenant, Bearer: bearer}, "127.0.0.1")
	if err != nil {
		t.Fatal("compose the existing real provider owner for the signed-in organization owner", err)
	}
	const issuer = "https://directory-source-projection-idp.example.invalid"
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
		Domains: []string{"directory-source-projection.example.invalid"}, IdempotencyKey: enterpriseKey(t, "directory-source-new-provider")})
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
	assertSchema(true)

	c.SSOProviderEnable = &reference.SSOProviderEnableConfiguration{TenantID: otpTenant, OrganizationID: referenceDirectoryOrganization,
		PolicyID: "reference-directory-source-enable", KeyReference: "issue-envelope", Authorization: referenceEnterpriseOIDCPolicy{}}
	c.HTTPSSOProviderEnable = nil
	domainStores, domainFeatures := compose(reference.DirectoryRoleInventoryValidate)
	t.Log("plan native-only provider enablement domain history")
	domainHistory := applyRequest(t, ctx, domainStores, []reference.ModuleID{"organization/postgres"})
	domainHistory.CommandID, domainHistory.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "directory-source-enable-domains")
	if len(domainHistory.Plan.Steps) != 2 {
		t.Fatal("native-only enablement did not select just its existing domain history")
	}
	for i, step := range domainHistory.Plan.Steps {
		if step.Owner != "organization/postgres" || step.FromVersion != uint64(i) || step.ToVersion != uint64(i+1) {
			t.Fatal("enablement changed an installed source predecessor instead of selecting domain history")
		}
	}
	if result, err := domainStores.ReferenceMigrationApply(ctx, domainHistory); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the real native-only domain history through Reference's owner", err)
	}
	if err := domainFeatures.Initialize(ctx); err != nil {
		t.Fatal("initialize native enablement without selecting an HTTP transport", err)
	}
	domainServer, err := reference.NewServer(serverConfig, deps, domainFeatures)
	if err != nil {
		t.Fatal(err)
	}
	assertDisabled(domainServer,
		disabledOperation{"identity.sso.provider.enable", http.MethodPost, "/v1/sso/provider/enable"},
		disabledOperation{"identity.sso.provider.register-oidc", http.MethodPost, "/v1/sso/provider/register-oidc"},
		disabledOperation{"identity.sso.signin-start", http.MethodPost, "/v1/sso/signin-start"})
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
	ownerFixture.activation = &referenceEnforcementActivationFixture{domain: "directory-source-projection.example.invalid"}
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
		CredentialCheckpoint:  checkpoint, IdempotencyKey: enterpriseKey(t, "directory-source-enable-new-provider")})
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
	assertSchema(true)
	proveReferenceNewProviderRetainedRolePreview(t, ctx, f, c, deps, workerConfigs, original, human,
		sso.ProviderID(enabled.Provider.ID), enabled.Provider.Version, 1, discoveredRoleWithdrawal, pagedRoleWithdrawal)
}
