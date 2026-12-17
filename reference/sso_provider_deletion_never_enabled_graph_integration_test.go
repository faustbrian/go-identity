//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresSSOProviderDeletionFinalization(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, ssoProviderDeletionHTTPS: true, ssoProviderDeletionFinalization: true,
	})
}

// The provider remains disabled: its same-pool login owner is selected solely
// to let the native owner prove the genuinely empty, protected SP source tail.
func proveReferenceNeverEnabledDeletionGraph(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, config reference.ReferenceConfig,
	workers []deliverypg.WorkerConfig, originalFeatures reference.FeatureSet, org organization.ID,
	policy referenceSSOProviderDeletionAuthorization, domainFixture referenceEnforcementAdminFixture,
	operator, auditOperator, auditApplication organization.Authentication, cookie *http.Cookie, csrf string,
) {
	t.Helper()
	if handle, err := originalFeatures.SSOProviderDeletionFinalization(); err == nil || handle != nil {
		t.Fatal("original graph exposed unselected provider finalization")
	}
	contracts := make(map[string]kernel.StatusConsumerContract)
	for _, consumer := range []string{"sso", "identity/session", "identity/session/valkey", "organization", "scim", "scim/organization", "authorization", "authorization/valkey", "audit"} {
		contracts[consumer] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("fixture-contract-" + consumer))}
	}
	preparation, err := reference.ComposeStoresWithDirectoryProviderSourceAdoption(c, deps, reference.DirectoryRoleInventoryExpand)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := preparation.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	expansion := applyRequest(t, ctx, preparation, []reference.ModuleID{"identity/postgres", "organization/postgres", "sso/postgres"})
	expansion.CommandID, expansion.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "provider-finalization-source-expand")
	if out, err := preparation.ReferenceMigrationApply(ctx, expansion); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("commit the existing native provider-source expansion before deletion selection", err)
	}

	// The native domain owner reads domain_claims during preparation. Its
	// released history is selected by SSO deletion, not the base signup graph.
	// Install it before asking the genuine owner to reserve or prove a domain.
	schemaOnly := c
	schemaOnly.SSOProviderDeletion = &reference.SSOProviderDeletionConfiguration{TenantID: otpTenant, OrganizationID: string(org),
		PolicyID: "reference-provider-deletion", KeyReference: "issue-envelope",
		Deletion: ssopg.ProviderDeletionConfig{Authorization: policy, ConsumerContracts: contracts, MaximumCascadeDuration: time.Hour}}
	domainStores, _ := composeReferenceNeverEnabledDeletionStage(t, "domain-schema", schemaOnly, deps, workers)
	domainHistory := applyRequest(t, ctx, domainStores, []reference.ModuleID{"organization/postgres", "sso/postgres"})
	domainHistory.CommandID, domainHistory.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "provider-finalization-domain-history")
	if out, err := domainStores.ReferenceMigrationApply(ctx, domainHistory); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("install the selected native domain history before genuine reservation", err)
	}

	organizations, err := originalFeatures.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	domainFixture.organization = org
	domainFixture.activation = &referenceEnforcementActivationFixture{domain: "provider-finalization.example.invalid"}
	domainOrganization := *c.Organization
	domainOrganization.Core.Teams = organization.TeamConfig{}
	domainOrganization.Core.DynamicRoles = organization.DynamicRoleConfig{}
	domainFixture.configuration.Organization = &domainOrganization
	owner, _ := referenceSSOProviderDeletionAuditOperator(t, ctx, originalFeatures, operator)
	proof := domainFixture.enforcementDomainProof(t, ctx, f, operator.Bearer,
		referenceEnforcementProvisionPolicy{owner: owner.UserID, org: org}, func() uint64 {
			current, err := organizations.Get(ctx, organization.ReadRequest{Authentication: operator, OrganizationID: org,
				CorrelationID: "provider-finalization-domain-version"})
			if err != nil || current.Organization.Version == 0 {
				t.Fatal("observe the real domain-change predecessor", err)
			}
			return current.Organization.Version
		})

	api := httptest.NewUnstartedServer(nil)
	t.Cleanup(api.Close)
	origin := "https://" + api.Listener.Addr().String()
	c = referenceNeverEnabledDeletionOrigin(c, origin)
	issuer := configureReferenceEnterpriseOIDC(t, &c, origin)
	c.HTTPEnterpriseOIDC = nil
	protocolClient := *issuer.server.Client()
	originalTransport, ok := protocolClient.Transport.(*http.Transport)
	if !ok || originalTransport == nil {
		t.Fatal("native OIDC configuration requires the genuine standard TLS transport")
	}
	// identity/oauth/provider.go clones and validates *http.Transport; wrapping
	// RoundTripper would be rejected before the native login owner can compose.
	protocolTransport := originalTransport.Clone()
	t.Cleanup(protocolTransport.CloseIdleConnections)
	var protocolCalls atomic.Int64
	dial := protocolTransport.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	protocolTransport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		protocolCalls.Add(1)
		return dial(ctx, network, address)
	}
	protocolClient.Transport = protocolTransport
	c.EnterpriseOIDC.Completion.Profiles[0].HTTPClient = &protocolClient
	setup := referenceSSOProviderNativeSetup(t, f, c, deps, operator.Bearer)
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := sso.NewOIDCStaticMetadata(issuer.metadata())
	if err != nil {
		t.Fatal(err)
	}
	registered, err := setup.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: string(org),
		CommandID: enterpriseCommand(t), Issuer: issuer.server.URL, StaticMetadata: metadata, Mapping: mapping,
		Domains: []string{proof.Domain}, IdempotencyKey: enterpriseKey(t, "provider-finalization-register")})
	if err != nil || registered.Provider.Enabled || registered.Provider.Version != 1 || registered.Provider.ID == "" {
		t.Fatal("register the actual disabled static provider", err)
	}
	provider := sso.ProviderID(registered.Provider.ID)
	history := prepareReferenceSSOProviderDeletionOIDCCredential(t, ctx, f, deps, setup, org, string(provider))
	profile := c.EnterpriseOIDC.Login.Profiles[0]
	profile.OrganizationID, profile.ProviderID, profile.Domain = org, provider, proof.Domain
	profile.ProviderVersion, profile.CredentialGeneration = 2, 1
	c.EnterpriseOIDC.Login.Profiles = []ssopg.StaticOIDCLoginProfile{profile}
	c.EnterpriseOIDC.Completion.Profiles[0].OrganizationID = org
	c.EnterpriseOIDC.Completion.Profiles[0].ProviderID = provider
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x71, 0x85})
	if err != nil {
		t.Fatal(err)
	}
	signing := ssopg.ProviderDeletionSessionAcknowledgementConfig{CurrentKeyVersion: 7,
		Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}}
	c.HTTPOrganization, c.HTTPDirectorySync = nil, nil
	c.SSOProviderDeletion = &reference.SSOProviderDeletionConfiguration{TenantID: otpTenant, OrganizationID: string(org),
		PolicyID: "reference-provider-deletion", KeyReference: "issue-envelope", Session: &signing, SessionProviderID: provider,
		Deletion: ssopg.ProviderDeletionConfig{Authorization: policy, ConsumerContracts: contracts, MaximumCascadeDuration: time.Hour}}
	c.HTTPSSOProviderDeletion = &reference.HTTPSSOProviderDeletionConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(origin)},
		AdminNamespace: "ref-deletion-finalization", AdminKey: [32]byte{0xe4},
		Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error { return ctx.Err() }}
	cacheProof := newReferenceSessionCacheProof(t)
	cacheProof.configure(t, &c)
	c.SSOProviderDeletionSessionCacheHistory = true
	c.SSOProviderDeletionSessionCache = &reference.SSOProviderDeletionSessionCacheConfiguration{Apply: true}
	until := time.Now().Add(2 * time.Minute)
	auditSelection := referenceSSOProviderDeletionAuditSelection(t, ctx, originalFeatures, org, auditOperator, auditApplication, until)
	organizationSelection := referenceSSOProviderDeletionOrganizationSelection(t, ctx, originalFeatures, org, auditOperator, until)
	authorizationSelection := referenceSSOProviderDeletionAuthorizationSelection(t, &organizationSelection)
	scimSelection := referenceSSOProviderDeletionSCIMSelection(t, ctx, originalFeatures, org, auditOperator, until)
	c.SSOProviderDeletionAudit, c.SSOProviderDeletionOrganization = &auditSelection, &organizationSelection
	c.SSOProviderDeletionAuthorization, c.SSOProviderDeletionSCIM = &authorizationSelection, &scimSelection
	c.SSOProviderDeletionSCIMOrganization = &reference.SSOProviderDeletionSCIMOrganizationConfiguration{
		Authorization: scimSelection.Authorization, Signing: scimSelection.Signing, CursorKey: scimSelection.CursorKey, Limits: scimSelection.Limits}
	c.SSOProviderDeletionOIDCCredential = &reference.SSOProviderDeletionOIDCCredentialConfiguration{
		RetirementPolicy: policy, AcknowledgementPolicy: policy, Signing: referenceSSOProviderDeletionOIDCCredentialSigning(t)}
	organizationConfig := *c.Organization
	organizationConfig.RoleProjection = &reference.OrganizationRoleProjectionConfiguration{DeploymentID: string(enterpriseCommand(t)),
		TenantID: otpTenant, OrganizationID: org, KeyReference: "issue-envelope", Timeout: 25 * time.Millisecond}
	c.Organization = &organizationConfig
	deps.OrganizationRoleProjectionClient = referenceAuthorizationCacheClient(t, cacheProof)
	c.SSOProviderDeletionAuthorizationCacheHistory = true
	cacheKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(9, [32]byte{0x49, 0x92})
	if err != nil {
		t.Fatal(err)
	}
	c.SSOProviderDeletionAuthorizationCache = &reference.SSOProviderDeletionAuthorizationCacheConfiguration{
		Signing: ssopg.ProviderDeletionAuthorizationCacheAcknowledgementConfig{CurrentKeyVersion: 9,
			Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{9: cacheKey}}}
	c.SSOProviderDeletionFinalization = &reference.SSOProviderDeletionFinalizationConfiguration{Authorization: policy}
	stores, features := composeReferenceNeverEnabledDeletionStage(t, "nine-owner", c, deps, workers)
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/session/postgres", "identity/mfa/postgres",
		"identity/risk/postgres", "organization/postgres", "sso/postgres", "scim/postgres", "audit/postgres", "rate-limit/postgres"})
	apply.CommandID, apply.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "provider-finalization-migrations")
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("apply every selected owner's real retained history", err)
	}
	installReferenceSSOProviderDeletionOrganizationIndex(t, ctx, f, stores, features)
	installReferenceSSOProviderDeletionSCIMOrganizationIndexes(t, ctx, f, stores, features)
	installReferenceSSOProviderDeletionSessionIndex(t, ctx, f, stores, features)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize one original nine-owner graph", err)
	}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("original nine-owner graph is not ready", ready.Failures)
	}
	api.Config.Handler = server.Handler()
	api.StartTLS()
	client := api.Client()
	client.Timeout, client.Jar = 5*time.Second, nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	before := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	if before.enabled || before.version != "2" || len(before.cascadeID) != 0 {
		t.Fatal("original browser admission requires the never-enabled native first rotation")
	}
	body, err := json.Marshal(map[string]any{"providerID": provider, "expectedVersion": 2})
	if err != nil {
		t.Fatal(err)
	}
	post := func() []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/v1/sso/provider/delete", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookie)
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", csrf)
		out, err := client.Do(request)
		if err != nil {
			t.Fatal("actual original deletion browser request failed", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(out.Body, 4097))
		closeErr := out.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || out.StatusCode != http.StatusOK || out.TLS == nil || !out.TLS.HandshakeComplete ||
			len(out.Header.Values("Set-Cookie")) != 0 || out.Header.Get("Cache-Control") != "no-store" ||
			out.Header.Get("Content-Type") != "application/json" || out.Header.Get("X-Content-Type-Options") != "nosniff" ||
			out.Header.Get("X-CSRF-Token") != "" || out.Header.Get("Authorization") != "" || out.Header.Get("Location") != "" {
			t.Fatal("original deletion did not return bounded credential-free HTTPS success", out.StatusCode)
		}
		for _, secret := range []string{cookie.Value, csrf, issuer.server.URL, "issue-envelope"} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("original deletion disclosed provider or browser custody")
			}
		}
		return data
	}
	first := post()
	var reply struct {
		Cascade struct {
			ID                  string            `json:"cascadeID"`
			Generation          uint64            `json:"generation"`
			Status              string            `json:"status"`
			ExternalLimitations []json.RawMessage `json:"externalLimitations"`
		} `json:"cascade"`
	}
	decoder := json.NewDecoder(bytes.NewReader(first))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reply) != nil || reply.Cascade.ID == "" || reply.Cascade.Generation != 1 ||
		reply.Cascade.Status != "deletion-pending" || reply.Cascade.ExternalLimitations == nil || len(reply.Cascade.ExternalLimitations) != 0 {
		t.Fatal("original browser did not expose only its actual pending generation")
	}
	pending := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	if pending.enabled || pending.version != "3" || pending.cascadeState != "pending" || pending.pending != 9 ||
		pending.consumers != 9 || base64.RawURLEncoding.EncodeToString(pending.cascadeID) != reply.Cascade.ID {
		t.Fatal("original browser admission did not establish exact local denial with nine pending owners")
	}
	if repeated := post(); !bytes.Equal(repeated, first) ||
		!reflect.DeepEqual(referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)), pending) {
		t.Fatal("original pending replay changed native admission or its effects")
	}
	proveReferenceNeverEnabledDeletionFinalization(t, ctx, f, features, org, provider, organization.CascadeID(reply.Cascade.ID),
		reply.Cascade.Generation, history.rotation, operator, auditOperator, auditApplication)
	sibling := referenceSSOProviderDeletionState(t, ctx, f, string(org), history.sibling)
	if sibling.enabled || sibling.version != "2" || len(sibling.cascadeID) != 0 ||
		referenceSSOOIDCCredentialCount(t, ctx, f, org, sso.ProviderID(history.sibling)) != 1 {
		t.Fatal("terminalization changed independent disabled-provider credential custody")
	}
	if repeated := post(); !bytes.Equal(repeated, first) {
		t.Fatal("terminal completion rewrote the original pending browser result")
	}
	if protocolCalls.Load() != 0 || issuer.posts.Load() != 0 || issuer.identities.Load() != 0 {
		t.Fatal("local empty-inventory settlement made a provider protocol call")
	}
}

func referenceNeverEnabledDeletionOrigin(c reference.StoreConfiguration, origin string) reference.StoreConfiguration {
	sessionConfig, otpConfig, signinConfig := *c.Session, *c.OTP, *c.PasswordSignin
	otpSignin, preAuth, httpSession := *c.OTP.Signin, *c.OTP.PreAuth, *c.HTTPSession
	otpConfig.Signin, otpConfig.PreAuth = &otpSignin, &preAuth
	bind := func(p reference.PasswordPreAuthConfiguration) *reference.PasswordPreAuthConfiguration {
		if suffix, ok := strings.CutPrefix(p.CallbackURL, p.Origin+"/"); ok {
			p.CallbackURL = origin + "/" + suffix
		}
		p.Origin = origin
		return &p
	}
	signinConfig.PreAuth = bind(*signinConfig.PreAuth)
	signinConfig.Native.Origins = append(slices.Clone(signinConfig.Native.Origins), origin)
	if !slices.Contains(signinConfig.Native.CallbackURLs, signinConfig.PreAuth.CallbackURL) {
		signinConfig.Native.CallbackURLs = append(slices.Clone(signinConfig.Native.CallbackURLs), signinConfig.PreAuth.CallbackURL)
	}
	signupConfig := *c.PasswordSignup
	signupConfig.PreAuth = bind(*signupConfig.PreAuth)
	signupConfig.Native.Origins = append(slices.Clone(signupConfig.Native.Origins), origin)
	if !slices.Contains(signupConfig.Native.CallbackURLs, signupConfig.PreAuth.CallbackURL) {
		signupConfig.Native.CallbackURLs = append(slices.Clone(signupConfig.Native.CallbackURLs), signupConfig.PreAuth.CallbackURL)
	}
	preAuth.Origin = origin
	httpSession.TrustedOrigins = []identityhttp.Origin{identityhttp.Origin(origin)}
	c.Session, c.OTP, c.PasswordSignin, c.HTTPSession = &sessionConfig, &otpConfig, &signinConfig, &httpSession
	c.PasswordSignup = &signupConfig
	return c
}

func composeReferenceNeverEnabledDeletionStage(t *testing.T, stage string, c reference.StoreConfiguration,
	deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig,
) (reference.StoreSet, reference.FeatureSet) {
	t.Helper()
	require := func(phase string, err error) {
		t.Helper()
		if err == nil {
			return
		}
		var invalid identity.InvalidInputError
		if errors.As(err, &invalid) {
			t.Fatalf("provider finalization %s/%s invalid field=%s", stage, phase, invalid.Field)
		}
		t.Fatalf("provider finalization %s/%s error class=%T", stage, phase, err)
	}
	stores, err := reference.ComposeStores(c, deps)
	require("stores", err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	require("providers", err)
	workers, err := reference.ComposeWorkers(stores, providers, workerConfigs...)
	require("workers", err)
	features, err := reference.ComposeFeatures(stores, providers, workers)
	require("features", err)
	return stores, features
}
