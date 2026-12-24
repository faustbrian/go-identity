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
	"net/netip"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresSSOProviderDeletionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderDeletionHTTPS: true})
}

func TestReferencePostgresSSOProviderDeletionAudit(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderDeletionHTTPS: true, ssoProviderDeletionAudit: true})
}

func TestReferencePostgresSSOProviderDeletionOrganization(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderDeletionHTTPS: true, ssoProviderDeletionOrganization: true})
}

type referenceSSOProviderDeletionSetupPolicy struct {
	sessionCache   bool
	oidcCredential bool
	finalization   bool
}

func (p referenceSSOProviderDeletionSetupPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if dc.PolicyRevision == 9 && dc.Request.Tenant == otpTenant && dc.Request.Subject.Kind == authorization.SubjectUser {
		switch dc.Request.Action {
		case "identity.sso.provider-deletion.settle", "identity.sso.provider-deletion.settle.recover":
			resource := dc.Request.Resource
			self := dc.Request.Subject.ID != "" && resource.Type == "identity.user" && resource.ID == authorization.ResourceID(dc.Request.Subject.ID)
			admission := dc.Request.Subject.ID != "" && resource.Type == "identity.request-admission" && resource.ID == authorization.ResourceID(dc.Request.Action)
			if p.finalization && (self || admission) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
			return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
		case "identity.sso.provider-deletion.retire-oidc-credential", "identity.sso.provider-deletion.retire-oidc-credential.recover",
			"identity.sso.provider-deletion.apply-sso-oidc-ack", "identity.sso.provider-deletion.apply-sso-oidc-ack.recover":
			resource := dc.Request.Resource
			self := dc.Request.Subject.ID != "" && resource.Type == "identity.user" && resource.ID == authorization.ResourceID(dc.Request.Subject.ID)
			admission := dc.Request.Subject.ID != "" && resource.Type == "identity.request-admission" && resource.ID == authorization.ResourceID(dc.Request.Action)
			if p.oidcCredential && (self || admission) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
			return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
		case "identity.sso.provider-deletion.session-cache-checkpoint", "identity.sso.provider-deletion.session-cache-checkpoint.recover",
			"identity.sso.provider-deletion.apply-session-cache-ack", "identity.sso.provider-deletion.apply-session-cache-ack.recover":
			resource := dc.Request.Resource
			self := dc.Request.Subject.ID != "" && resource.Type == "identity.user" && resource.ID == authorization.ResourceID(dc.Request.Subject.ID)
			admission := dc.Request.Subject.ID != "" && resource.Type == "identity.request-admission" && resource.ID == authorization.ResourceID(dc.Request.Action)
			if p.sessionCache && (self || admission) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
			return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
		case "identity.sso.provider.delete", "identity.sso.provider.delete.recover",
			"identity.sso.provider-deletion.apply-scim-organization-ack", "identity.sso.provider-deletion.apply-scim-organization-ack.recover",
			"identity.sso.provider-deletion.retire-directory-membership-grant", "identity.sso.provider-deletion.retire-directory-membership-grant.recover",
			"identity.sso.provider-deletion.retire-directory-team-grant", "identity.sso.provider-deletion.retire-directory-team-grant.recover",
			"identity.sso.provider-deletion.scim-inventory-settle", "identity.sso.provider-deletion.scim-inventory-settle.recover",
			"identity.sso.provider-deletion.retire-scim-connection", "identity.sso.provider-deletion.retire-scim-connection.recover",
			"identity.sso.provider-deletion.audit-ack", "identity.sso.provider-deletion.audit-ack.recover",
			"identity.sso.provider-deletion.apply-audit-ack", "identity.sso.provider-deletion.apply-audit-ack.recover",
			"identity.sso.provider-deletion.session-revoke", "identity.sso.provider-deletion.session-revoke.recover",
			"identity.sso.provider-deletion.session-checkpoint", "identity.sso.provider-deletion.session-checkpoint.recover",
			"identity.sso.provider-deletion.session-ack", "identity.sso.provider-deletion.session-ack.recover",
			"identity.sso.provider-deletion.apply-session-ack", "identity.sso.provider-deletion.apply-session-ack.recover",
			"identity.sso.provider-deletion.organization-role-retire", "identity.sso.provider-deletion.organization-role-retire.recover",
			"identity.sso.provider-deletion.apply-authorization-ack", "identity.sso.provider-deletion.apply-authorization-ack.recover",
			"identity.sso.provider-deletion.apply-authorization-cache-ack", "identity.sso.provider-deletion.apply-authorization-cache-ack.recover",
			"identity.sso.provider-deletion.apply-organization-ack", "identity.sso.provider-deletion.apply-organization-ack.recover":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (referenceEnterpriseOIDCPolicy{}).Decide(ctx, dc)
}

type referenceSSOProviderDeletionAuthorization struct {
	referenceSSOProviderUpdateAuthorization
}

func (p referenceSSOProviderDeletionAuthorization) ObserveProviderDeleteAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderDeleteAuthorizationEvidence, error) {
	return p.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
}

func proveReferenceSSOProviderDeletionHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase, origin string, cookies []*http.Cookie, csrf string,
	auditSelected, organizationSelected, sessionSelected, authorizationSelected bool, deliveryWorkers reference.WorkerSet, messages <-chan string,
	scimSelection ...bool,
) {
	t.Helper()
	scimSelected := len(scimSelection) > 0 && scimSelection[0]
	scimConfigured := len(scimSelection) > 1 && scimSelection[1]
	scimOrganizationSelected := len(scimSelection) > 2 && scimSelection[2]
	authorizationCacheSelected := len(scimSelection) > 4 && scimSelection[4]
	authorizationCacheLostReply := len(scimSelection) > 5 && scimSelection[5]
	oidcCredentialSelected := len(scimSelection) > 6 && scimSelection[6]
	finalizationSelected := len(scimSelection) > 7 && scimSelection[7]
	if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly || csrf == "" {
		t.Fatal("provider deletion requires the genuine original browser cookie and synchronizer")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("parse original provider-deletion browser token")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("provider-deletion browser session is not current", err)
	}
	actor, err := read.Session.Bindings()
	if err != nil || actor.Authentication.Proof.Method != "password" {
		t.Fatal("provider-deletion browser lost genuine password provenance", err)
	}
	ownerFixture := referenceEnforcementAdminFixture{configuration: c, owner: actor.UserID}
	bearer := ownerFixture.enforcementProviderBearer(t, ctx, f, features)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
		IdempotencyKey: enterpriseKey(t, "provider-deletion-organization"), Name: "Provider deletion", Slug: "provider-deletion", CorrelationID: "provider-deletion-organization"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID == "" {
		t.Fatal("real signed-in owner did not create its native organization", err)
	}
	var auditAuth, applicationAuth organization.Authentication
	if auditSelected || organizationSelected || scimSelected || scimOrganizationSelected || finalizationSelected {
		auditAuth, applicationAuth = prepareReferenceSSOProviderDeletionAuditActors(t, ctx, f, c, features, deliveryWorkers,
			origin, messages, created.OrganizationID, organization.Authentication{TenantID: otpTenant, Bearer: bearer})
	}
	var directoryMember identity.UserID
	if scimOrganizationSelected {
		directoryMember = prepareReferenceSSOProviderDeletionOrdinaryMember(t, ctx, features, created.OrganizationID,
			organization.Authentication{TenantID: otpTenant, Bearer: bearer}, applicationAuth)
	}
	read, err = sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("organization creation lost current browser authority", err)
	}
	actor, err = read.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := actor.Authority.Bindings()
	if err != nil || authority.Authorization.Version == 0 {
		t.Fatal("original owner has no independently observed native authorization epoch", err)
	}
	var now time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	policy := referenceSSOProviderDeletionAuthorization{referenceSSOProviderUpdatePolicy(t, actor.UserID, created.OrganizationID, authority.Authorization.Version, now.Add(2*time.Minute))}
	foreignPolicy := referenceSSOProviderDeletionAuthorization{referenceSSOProviderUpdatePolicy(t, actor.UserID, "provider-deletion-foreign-organization", authority.Authorization.Version, now.Add(2*time.Minute))}
	if finalizationSelected {
		proveReferenceNeverEnabledDeletionGraph(t, ctx, f, c, deps, config, workers, features, created.OrganizationID,
			policy, ownerFixture, organization.Authentication{TenantID: otpTenant, Bearer: bearer},
			auditAuth, applicationAuth, cookies[0], csrf)
		return
	}
	var oidcCredentialConfig *reference.SSOProviderDeletionOIDCCredentialConfiguration
	if oidcCredentialSelected {
		oidcCredentialConfig = &reference.SSOProviderDeletionOIDCCredentialConfiguration{
			RetirementPolicy: policy, AcknowledgementPolicy: policy,
			Signing: referenceSSOProviderDeletionOIDCCredentialSigning(t),
		}
	}
	var auditConfig *reference.SSOProviderDeletionAuditConfiguration
	if auditSelected {
		selection := referenceSSOProviderDeletionAuditSelection(t, ctx, features, created.OrganizationID, auditAuth, applicationAuth, now.Add(2*time.Minute))
		auditConfig = &selection
	}
	var organizationConfig *reference.SSOProviderDeletionOrganizationConfiguration
	var scimConfig *reference.SSOProviderDeletionSCIMConfiguration
	var scimOrganizationConfig *reference.SSOProviderDeletionSCIMOrganizationConfiguration
	if scimOrganizationSelected {
		selection := referenceSSOProviderDeletionSCIMSelection(t, ctx, features, created.OrganizationID, auditAuth, now.Add(2*time.Minute))
		scimOrganizationConfig = &reference.SSOProviderDeletionSCIMOrganizationConfiguration{
			Authorization: selection.Authorization, Signing: selection.Signing, CursorKey: selection.CursorKey, Limits: selection.Limits}
	}
	if scimSelected {
		selection := referenceSSOProviderDeletionSCIMSelection(t, ctx, features, created.OrganizationID, auditAuth, now.Add(2*time.Minute))
		scimConfig = &selection
	}
	if organizationSelected {
		selection := referenceSSOProviderDeletionOrganizationSelection(t, ctx, features, created.OrganizationID, auditAuth, now.Add(2*time.Minute))
		organizationConfig = &selection
	}
	var authorizationConfig *reference.SSOProviderDeletionAuthorizationConfiguration
	if authorizationSelected {
		selection := referenceSSOProviderDeletionAuthorizationSelection(t, organizationConfig)
		authorizationConfig = &selection
	}
	var roleSelection, unrelatedRoleSelection reference.OrganizationRoleProjectionConfiguration
	var cacheConfig *reference.SSOProviderDeletionAuthorizationCacheConfiguration
	var cacheReplyLoss *referenceAuthorizationCacheLostReplyClient
	if authorizationCacheSelected {
		deps.OrganizationRoleProjectionClient = referenceAuthorizationCacheClient(t, newReferenceSessionCacheProof(t))
		roleSelection = reference.OrganizationRoleProjectionConfiguration{DeploymentID: string(enterpriseCommand(t)), TenantID: otpTenant,
			OrganizationID: created.OrganizationID, KeyReference: "issue-envelope", Timeout: 25 * time.Millisecond}
		unrelatedRoleSelection = roleSelection
		unrelatedRoleSelection.DeploymentID = string(enterpriseCommand(t))
		if authorizationCacheLostReply {
			cacheReplyLoss = newReferenceAuthorizationCacheLostReplyClient(t, deps.OrganizationRoleProjectionClient, roleSelection)
			deps.OrganizationRoleProjectionClient = cacheReplyLoss
		}
		key, err := identity.NewLifecycleAcknowledgementEvidenceKey(9, [32]byte{0x49, 0x92})
		if err != nil {
			t.Fatal(err)
		}
		cacheConfig = &reference.SSOProviderDeletionAuthorizationCacheConfiguration{Signing: ssopg.ProviderDeletionAuthorizationCacheAcknowledgementConfig{
			CurrentKeyVersion: 9, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{9: key}}}
	}
	// These are the native pending-admission fixture's nine frozen contracts.
	// A manifest entry requires later consumer work; it acknowledges none.
	contracts := make(map[string]kernel.StatusConsumerContract)
	for _, consumer := range []string{"sso", "identity/session", "identity/session/valkey", "organization", "scim", "scim/organization", "authorization", "authorization/valkey", "audit"} {
		contracts[consumer] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("fixture-contract-" + consumer))}
	}
	// Commit existing expansion before selecting the separately validated
	// deletion writer. This preparation graph selects no deletion admission.
	preparation, err := reference.ComposeStoresWithDirectoryProviderSourceAdoption(c, deps, reference.DirectoryRoleInventoryExpand)
	if err != nil {
		t.Fatal("compose the existing provider-source expansion", err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := preparation.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	expansion := applyRequest(t, ctx, preparation, []reference.ModuleID{"identity/postgres", "organization/postgres", "sso/postgres"})
	expansion.CommandID, expansion.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "provider-deletion-migrations-expand")
	if result, err := preparation.ReferenceMigrationApply(ctx, expansion); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("commit the existing provider-source expansion", err)
	}
	type graph struct {
		client        *http.Client
		base, origin  string
		features      reference.FeatureSet
		configuration reference.StoreConfiguration
	}
	// The selected graph composes provider lifecycle hooks; the others do not.
	lifecycle := &referenceProviderLifecycleHook{}
	composedHooks := map[string]*ssopg.ProviderHooks{"selected": referenceProviderLifecycleHooks(t, lifecycle)}
	compose := func(org string, authorization referenceSSOProviderDeletionAuthorization, browser, migrate bool, suffix string) graph {
		t.Helper()
		api := httptest.NewUnstartedServer(nil)
		t.Cleanup(api.Close)
		selectedOrigin := "https://" + api.Listener.Addr().String()
		selected := c
		selected.HTTPOrganization, selected.HTTPDirectorySync = nil, nil
		selected.SSOProviderDeletion = &reference.SSOProviderDeletionConfiguration{TenantID: otpTenant, OrganizationID: org,
			PolicyID: "reference-provider-deletion", KeyReference: "issue-envelope", Deletion: ssopg.ProviderDeletionConfig{
				Authorization: authorization, ConsumerContracts: contracts, MaximumCascadeDuration: time.Hour}, Hooks: composedHooks[suffix]}
		if authorizationCacheSelected {
			selected.SSOProviderDeletionAuthorizationCacheHistory = true
			if suffix == "selected" || suffix == "unrelated-cache" {
				organizationConfig := *selected.Organization
				projection := roleSelection
				if suffix == "unrelated-cache" {
					projection = unrelatedRoleSelection
				}
				organizationConfig.RoleProjection = &projection
				selected.Organization = &organizationConfig
			}
		}
		selected.HTTPSSOProviderDeletion = nil
		if suffix == "selected" {
			selected.SSOProviderDeletionOIDCCredential = oidcCredentialConfig
			selected.SSOProviderDeletionAudit = auditConfig
			selected.SSOProviderDeletionOrganization = organizationConfig
			selected.SSOProviderDeletionSCIM = scimConfig
			selected.SSOProviderDeletionSCIMOrganization = scimOrganizationConfig
			selected.SSOProviderDeletionAuthorization = authorizationConfig
			selected.SSOProviderDeletionAuthorizationCache = cacheConfig
		}
		if browser {
			selected.HTTPSSOProviderDeletion = &reference.HTTPSSOProviderDeletionConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(selectedOrigin)},
				AdminNamespace: "ref-deletion-" + suffix, AdminKey: [32]byte{0xe2}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
					t.Error("healthy provider deletion unexpectedly exhausted administrative admission")
					return ctx.Err()
				}}
		}
		stores, selectedFeatures := composeReferenceAPIKeyGraph(t, selected, deps, workers)
		if migrate {
			owners := []reference.ModuleID{"organization/postgres", "sso/postgres"}
			if selected.SSOProviderDeletionSCIM != nil || selected.SSOProviderDeletionSCIMOrganization != nil {
				owners = append(owners, "scim/postgres")
			}
			if browser {
				owners = append(owners, "rate-limit/postgres")
			}
			if selected.SSOProviderDeletionAudit != nil {
				owners = append(owners, "audit/postgres")
			}
			apply := applyRequest(t, ctx, stores, owners)
			apply.CommandID, apply.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "provider-deletion-migrations-"+suffix)
			if result, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
				t.Fatal("apply actual selected provider-deletion migrations", err)
			}
		}
		if selected.SSOProviderDeletionOrganization != nil && migrate {
			installReferenceSSOProviderDeletionOrganizationIndex(t, ctx, f, stores, selectedFeatures)
		}
		if selected.SSOProviderDeletionSCIMOrganization != nil && migrate {
			installReferenceSSOProviderDeletionSCIMOrganizationIndexes(t, ctx, f, stores, selectedFeatures)
		}
		if err := selectedFeatures.Initialize(ctx); err != nil {
			t.Fatal("initialize actual provider-deletion graph", err)
		}
		server, err := reference.NewServer(config, deps, selectedFeatures)
		if err != nil {
			t.Fatal("compose actual browser provider-deletion server", err)
		}
		if ready := server.Readiness(ctx); !ready.Ready {
			t.Fatal("provider-deletion graph is not ready", ready.Failures)
		}
		api.Config.Handler = server.Handler()
		api.StartTLS()
		client := api.Client()
		client.Timeout, client.Jar = 5*time.Second, nil
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return graph{client: client, base: api.URL, origin: selectedOrigin, features: selectedFeatures, configuration: selected}
	}
	nativeOnly := compose(string(created.OrganizationID), policy, false, true, "native")
	selected := compose(string(created.OrganizationID), policy, true, true, "selected")
	var unrelatedCache graph
	if authorizationCacheSelected {
		unrelatedCache = compose(string(created.OrganizationID), policy, false, false, "unrelated-cache")
		proveReferenceAuthorizationCacheSelection(t, selected.configuration, deps, nativeOnly.features)
	}
	foreign := compose("provider-deletion-foreign-organization", policy, true, false, "foreign")
	unauthorized := compose(string(created.OrganizationID), foreignPolicy, true, false, "denied")
	ownerFixture.organization = created.OrganizationID
	ownerFixture.activation = &referenceEnforcementActivationFixture{domain: "provider-deletion.example.invalid"}
	currentOrganizationVersion := func() uint64 {
		t.Helper()
		current, err := organizations.Get(ctx, organization.ReadRequest{
			Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
			OrganizationID: created.OrganizationID, CorrelationID: "provider-deletion-domain-version",
		})
		if err != nil || current.Organization.Version == 0 {
			t.Fatal("observe the current native organization version before its domain change", err)
		}
		return current.Organization.Version
	}
	// The proof helper opens a domain-only contributor; its configuration
	// must not inherit the selected graph's unrelated team or role features.
	domainProofFixture := ownerFixture
	domainProofOrganization := *ownerFixture.configuration.Organization
	domainProofOrganization.Core.Teams = organization.TeamConfig{}
	domainProofOrganization.Core.DynamicRoles = organization.DynamicRoleConfig{}
	domainProofFixture.configuration.Organization = &domainProofOrganization
	proof := domainProofFixture.enforcementDomainProof(t, ctx, f, bearer,
		referenceEnforcementProvisionPolicy{owner: actor.UserID, org: created.OrganizationID}, currentOrganizationVersion)
	if sessionSelected {
		proveReferenceSSOProviderDeletionSessionHTTPS(t, ctx, f, c, deps, config, workers, features, created.OrganizationID,
			proof, policy, contracts, organization.Authentication{TenantID: otpTenant, Bearer: bearer}, cookies[0], csrf,
			len(scimSelection) > 3 && scimSelection[3])
		return
	}

	var providerConnections atomic.Int64
	idp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	idp.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			providerConnections.Add(1)
		}
	}
	idp.StartTLS()
	t.Cleanup(idp.Close)
	setup := referenceSSOProviderNativeSetup(t, f, c, deps, bearer)
	if authorizationCacheSelected {
		nativeOwner, err := setup.ForOrganization(string(created.OrganizationID))
		if err != nil {
			t.Fatal(err)
		}
		nativeOwner, err = nativeOwner.WithProviderDeletion(ssopg.ProviderDeletionConfig{Authorization: policy,
			ConsumerContracts: contracts, MaximumCascadeDuration: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		nativeOwner, err = nativeOwner.WithProviderDeletionOrganizationConsumerApplication(organizationConfig.Signing)
		if err != nil {
			t.Fatal(err)
		}
		nativeOwner, err = nativeOwner.WithProviderDeletionAuthorizationConsumerApplication(authorizationConfig.Signing)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := nativeOwner.WithProviderDeletionAuthorizationCacheApplication(cacheConfig.Signing); err == nil {
			t.Fatal("native owner without a selected role projection accepted cache acknowledgement application")
		}
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: idp.URL, AuthorizationEndpoint: idp.URL + "/authorize", TokenEndpoint: idp.URL + "/token", JWKSURI: idp.URL + "/keys"})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := setup.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: string(created.OrganizationID), CommandID: enterpriseCommand(t),
		Issuer: idp.URL, StaticMetadata: metadata, Mapping: mapping, Domains: []string{proof.Domain}, IdempotencyKey: enterpriseKey(t, "provider-deletion-register")})
	if err != nil || registered.Provider.Enabled || registered.Provider.Version != 1 || registered.Provider.ID == "" {
		t.Fatal("native owner did not register a disabled static OIDC predecessor", err)
	}
	provider := registered.Provider.ID
	expectedVersion := uint64(1)
	var oidcCredentialHistory referenceSSOOIDCCredentialHistory
	if oidcCredentialSelected {
		oidcCredentialHistory = prepareReferenceSSOProviderDeletionOIDCCredential(t, ctx, f, deps, setup, created.OrganizationID, provider)
		expectedVersion = 2
	}
	if scimConfig != nil {
		prepareReferenceSSOProviderDeletionSCIMHistory(t, ctx, f, created.OrganizationID, sso.ProviderID(provider), scimConfigured)
	}
	var directoryTarget ssopg.ProviderDeletionSCIMMembershipGrantTarget
	if scimOrganizationConfig != nil {
		directoryTarget = prepareReferenceSSOProviderDeletionSCIMOrganizationHistory(t, ctx, f, created.OrganizationID, sso.ProviderID(provider), directoryMember)
	}
	var organizationHistory referenceSSOProviderDeletionOrganizationHistory
	var selectedWarm, unrelatedWarm referenceAuthorizationCacheWarmView
	if organizationSelected {
		enableReferenceSSOProviderDeletionOrganizationFixture(t, ctx, deps, setup, created.OrganizationID, provider, proof)
		expectedVersion = 3
		organizationHistory = prepareReferenceSSOProviderDeletionOrganizationHistory(t, ctx, f, features, created.OrganizationID,
			sso.ProviderID(provider), organization.Authentication{TenantID: otpTenant, Bearer: bearer}, applicationAuth)
		if authorizationCacheSelected {
			prepareReferenceAuthorizationCacheRoles(t, ctx, f, created.OrganizationID, provider, identity.UserID(organizationHistory.target))
			organizationHistory.preserved = referenceSSOProviderDeletionOrganizationHistoryState(t, ctx, f, created.OrganizationID)
			selectedWarm = warmReferenceAuthorizationCacheView(t, ctx, f, selected.features, deps.OrganizationRoleProjectionClient, roleSelection,
				applicationAuth, identity.UserID(organizationHistory.target))
			unrelatedWarm = warmReferenceAuthorizationCacheView(t, ctx, f, unrelatedCache.features, deps.OrganizationRoleProjectionClient, unrelatedRoleSelection,
				applicationAuth, identity.UserID(organizationHistory.target))
		}
	}
	state := func() referenceSSOProviderDeletionSnapshot {
		return referenceSSOProviderDeletionState(t, ctx, f, string(created.OrganizationID), provider)
	}
	before := state()
	if before.enabled != organizationSelected || before.version != strconv.FormatUint(expectedVersion, 10) || len(before.cascadeID) != 0 || before.consumers != 0 {
		t.Fatal("browser deletion did not start from the selected provider version without a cascade")
	}
	body, err := json.Marshal(map[string]any{"providerID": provider, "expectedVersion": expectedVersion})
	if err != nil {
		t.Fatal(err)
	}
	type response struct {
		status int
		body   []byte
	}
	post := func(target graph, body []byte, synchronizer, key string) response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.base+"/v1/sso/provider/delete", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		request.Header.Set("Origin", target.origin)
		request.Header.Set("Content-Type", "application/json")
		if synchronizer != "" {
			request.Header.Set("X-CSRF-Token", synchronizer)
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		out, err := target.client.Do(request)
		if err != nil {
			t.Fatal("real provider-deletion HTTPS request failed", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(out.Body, 4097))
		closeErr := out.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || out.TLS == nil || !out.TLS.HandshakeComplete ||
			len(out.Header.Values("Set-Cookie")) != 0 || out.Header.Get("X-CSRF-Token") != "" || out.Header.Get("Authorization") != "" || out.Header.Get("Location") != "" {
			t.Fatal("provider deletion lost bounded TLS response or issued browser credentials")
		}
		for _, secret := range []string{cookies[0].Value, csrf, synchronizer, key, "issue-envelope", idp.URL} {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("provider deletion disclosed browser custody or private provider input")
			}
		}
		if out.StatusCode != http.StatusNotFound && (out.Header.Get("Content-Type") != "application/json" || out.Header.Get("Cache-Control") != "no-store" || out.Header.Get("X-Content-Type-Options") != "nosniff") {
			t.Fatal("provider deletion returned cacheable or undocumented response metadata")
		}
		if out.StatusCode != http.StatusOK && out.StatusCode != http.StatusNotFound {
			var fields map[string]json.RawMessage
			var code string
			if json.Unmarshal(data, &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code == "" {
				t.Fatal("provider deletion denial disclosed cascade or checkpoint output")
			}
		}
		return response{out.StatusCode, data}
	}
	for _, target := range []graph{{client: originalClient, base: originalBase, origin: origin}, nativeOnly} {
		if out := post(target, body, csrf, ""); out.status != http.StatusNotFound || !reflect.DeepEqual(state(), before) {
			t.Fatal("unselected graph exposed browser deletion or durable effects", out.status)
		}
	}
	for _, denial := range []struct {
		target graph
		proof  string
	}{{selected, ""}, {foreign, csrf}, {unauthorized, csrf}} {
		if out := post(denial.target, body, denial.proof, ""); out.status != http.StatusForbidden || !reflect.DeepEqual(state(), before) {
			t.Fatal("missing custody or current scoped authority admitted provider deletion", out.status)
		}
	}
	if out := post(selected, body, csrf, "provider-delete-caller-key"); out.status != http.StatusBadRequest || !reflect.DeepEqual(state(), before) {
		t.Fatal("public repeat deletion accepted a caller-selected idempotency key", out.status)
	}
	first := post(selected, body, csrf, "")
	var reply struct {
		Cascade struct {
			ID                  string            `json:"cascadeID"`
			Generation          uint64            `json:"generation"`
			Status              string            `json:"status"`
			ExternalLimitations []json.RawMessage `json:"externalLimitations"`
		} `json:"cascade"`
	}
	decoder := json.NewDecoder(bytes.NewReader(first.body))
	decoder.DisallowUnknownFields()
	var fields map[string]json.RawMessage
	if first.status != http.StatusOK || decoder.Decode(&reply) != nil || json.Unmarshal(first.body, &fields) != nil || len(fields) != 1 ||
		reply.Cascade.ID == "" || reply.Cascade.Generation != 1 || reply.Cascade.Status != "deletion-pending" || reply.Cascade.ExternalLimitations == nil || len(reply.Cascade.ExternalLimitations) != 0 {
		t.Fatal("browser deletion did not return only its original generation-one pending cascade", first.status)
	}
	after := state()
	orgBefore, parseErr := strconv.ParseUint(before.organizationVersion, 10, 64)
	afterVersion := strconv.FormatUint(expectedVersion+1, 10)
	if parseErr != nil || after.enabled || after.version != afterVersion || after.organizationVersion != strconv.FormatUint(orgBefore+1, 10) ||
		base64.RawURLEncoding.EncodeToString(after.cascadeID) != reply.Cascade.ID || after.generation != "1" || after.cascadeState != "pending" || after.command == "" ||
		after.commands != before.commands+1 || after.keys != before.keys+1 || after.effects != before.effects+1 || after.cascades != before.cascades+1 ||
		after.consumers != before.consumers+9 || after.pending != after.consumers || after.audits != before.audits+1 || after.events != before.events+1 || after.terminal != before.terminal {
		t.Fatal("browser deletion did not commit one local denial and original nine-consumer pending effect set")
	}
	command, err := base64.RawURLEncoding.DecodeString(after.command)
	if err != nil {
		t.Fatal("native deletion cascade lost its original command identity")
	}
	var audits, events int64
	var payload []byte
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.tenant_id=$2
  AND r.action='identity.sso.provider.delete' AND r.outcome=1 AND r.actor_id=$3 AND r.subject_id=$4),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.command_id=$1 AND b.tenant_id=$2 AND m.topic='enterprise_provider.deletion_requested.v1'),
 (SELECT m.payload FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.command_id=$1 AND b.tenant_id=$2 AND m.topic='enterprise_provider.deletion_requested.v1')`,
		command, otpTenant, string(actor.UserID), provider).Scan(&audits, &events, &payload)
	var event struct {
		CascadeID         string `json:"cascade_id"`
		CascadeGeneration string `json:"cascade_generation"`
		AfterVersion      string `json:"after_version"`
		SubjectID         string `json:"subject_id"`
	}
	if err != nil || audits != 1 || events != 1 || json.Unmarshal(payload, &event) != nil || event.CascadeID != reply.Cascade.ID || event.CascadeGeneration != "1" || event.AfterVersion != afterVersion || event.SubjectID != provider {
		t.Fatal("pending cascade did not retain its exact actor-bound audit and deletion-requested event", err)
	}
	if len(lifecycle.before) != 1 || len(lifecycle.after) != 1 || lifecycle.after[0].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted ||
		lifecycle.field(t, "sso_provider_operation") != "identity.sso.provider.delete" || lifecycle.field(t, "sso_provider_id") != provider ||
		lifecycle.field(t, "sso_provider_organization") != string(created.OrganizationID) || lifecycle.after[0].Context.CommandID != lifecycle.before[0].Context.CommandID {
		t.Fatal("the composed provider deletion did not run its direct hook once with the redacted proposal and observe the commit")
	}
	if repeat := post(selected, body, csrf, ""); repeat.status != http.StatusOK || !bytes.Equal(repeat.body, first.body) || !reflect.DeepEqual(state(), after) {
		t.Fatal("exact repeated provider/version changed the original pending cascade or repeated effects", repeat.status)
	}
	if len(lifecycle.before) != 1 {
		t.Fatal("a replayed provider deletion ran its direct hook again")
	}
	if out := post(unauthorized, body, csrf, ""); out.status != http.StatusForbidden || !reflect.DeepEqual(state(), after) {
		t.Fatal("current deletion policy denial recovered historical cascade metadata", out.status)
	}
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	router, err := ssopg.NewProviderRouter(f.pool, ssopg.ProviderRouterConfig{Clock: c.Session.Native.Execution.Clock, Envelope: crypto,
		MaximumDuration: 3 * time.Second, Lifetime: 8 * time.Second, PolicyVersion: 1, MaximumProviders: 4})
	if err != nil {
		t.Fatal(err)
	}
	routeRequest, err := sso.NewDomainRouteRequest(otpTenant, proof.Domain, sso.ProviderID(provider))
	if err != nil {
		t.Fatal(err)
	}
	if route, err := router.Route(ctx, routeRequest); !errors.Is(err, sso.ErrForbidden) || route.Value != "" || !reflect.DeepEqual(state(), after) {
		t.Fatal("pending deletion admitted local provider use or advanced cleanup", err)
	}
	if providerConnections.Load() != 0 {
		t.Fatal("pending deletion admission or local denial contacted the configured provider")
	}
	if handle, err := nativeOnly.features.SSOProviderDeletionAudit(); handle != nil || err == nil {
		t.Fatal("pending admission without audit selection exposed the audit consumer")
	}
	if handle, err := nativeOnly.features.SSOProviderDeletionSCIM(); handle != nil || err == nil {
		t.Fatal("pending admission without SCIM selection exposed its consumer")
	}
	if handle, err := nativeOnly.features.SSOProviderDeletionSCIMOrganization(); handle != nil || err == nil {
		t.Fatal("pending admission without directory selection exposed its consumer")
	}
	if oidcCredentialConfig != nil {
		if handle, err := nativeOnly.features.SSOProviderDeletionOIDCCredential(); handle != nil || err == nil {
			t.Fatal("schema predecessor exposed unselected SSO credential retirement")
		}
		proveReferenceSSOProviderDeletionOIDCCredential(t, ctx, f, selected.features, created.OrganizationID,
			sso.ProviderID(provider), organization.CascadeID(reply.Cascade.ID), reply.Cascade.Generation,
			organization.Authentication{TenantID: otpTenant, Bearer: bearer}, oidcCredentialHistory, oidcCredentialConfig.Signing,
			c.Session.Native.Execution.Repository.Schema)
		if providerConnections.Load() != 0 {
			t.Fatal("native credential retirement or signed SSO acknowledgement contacted the provider")
		}
	}
	if scimOrganizationConfig != nil {
		application, predecessor := proveReferenceSSOProviderDeletionSCIMOrganization(t, ctx, f, selected.features, created.OrganizationID,
			sso.ProviderID(provider), organization.CascadeID(reply.Cascade.ID), reply.Cascade.Generation, auditAuth, scimOrganizationConfig.Signing, directoryTarget)
		rotated, err := identity.NewLifecycleAcknowledgementEvidenceKey(8, [32]byte{0x85, 0x92})
		if err != nil {
			t.Fatal(err)
		}
		originalKey := scimOrganizationConfig.Signing.Keys[7]
		scimOrganizationConfig.Signing = ssopg.ProviderDeletionSCIMAcknowledgementConfig{CurrentKeyVersion: 8,
			Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: originalKey, 8: rotated}}
		reconstructed := compose(string(created.OrganizationID), policy, true, false, "selected")
		proveReferenceSSOProviderDeletionSCIMOrganizationKeyReplay(t, ctx, reconstructed.features, auditAuth, sso.ProviderID(provider),
			organization.CascadeID(reply.Cascade.ID), reply.Cascade.Generation, predecessor, application, originalKey)
		if handle, err := reconstructed.features.SSOProviderDeletionSCIM(); handle != nil || err == nil {
			t.Fatal("directory schema predecessor selected core SCIM runtime")
		}
		if providerConnections.Load() != 0 {
			t.Fatal("local directory retirement or application contacted the configured provider")
		}
	}
	if scimConfig != nil {
		proveReferenceSSOProviderDeletionSCIM(t, ctx, f, selected.features, created.OrganizationID, sso.ProviderID(provider),
			organization.CascadeID(reply.Cascade.ID), reply.Cascade.Generation, auditAuth, scimConfig.Signing, scimConfigured)
		if providerConnections.Load() != 0 {
			t.Fatal("SCIM settlement contacted the configured provider")
		}
	}
	if auditConfig != nil {
		proveReferenceSSOProviderDeletionAudit(t, ctx, f, selected.features, created.OrganizationID, sso.ProviderID(provider),
			organization.CascadeID(reply.Cascade.ID), reply.Cascade.Generation, auditAuth, applicationAuth, auditConfig.Signing)
		if providerConnections.Load() != 0 {
			t.Fatal("local audit acknowledgement or application contacted the configured provider")
		}
	}
	if handle, err := nativeOnly.features.SSOProviderDeletionOrganization(); handle != nil || err == nil {
		t.Fatal("pending admission without organization selection exposed its consumer")
	}
	if organizationConfig != nil {
		if authorizationConfig != nil {
			assertReferenceSSOProviderDeletionAuthorizationPending(t, ctx, selected.features, auditAuth, sso.ProviderID(provider), organization.CascadeID(reply.Cascade.ID), reply.Cascade.Generation)
		}
		if handle, err := selected.features.SSOProviderDeletionAudit(); handle != nil || err == nil {
			t.Fatal("organization installed the audit schema but must not expose audit operations")
		}
		proveReferenceSSOProviderDeletionOrganization(t, ctx, f, selected.features, created.OrganizationID, sso.ProviderID(provider),
			organization.CascadeID(reply.Cascade.ID), reply.Cascade.Generation, auditAuth, organizationConfig.Signing, organizationHistory)
		if authorizationConfig != nil {
			proveReferenceSSOProviderDeletionAuthorization(t, ctx, f, selected.features, nativeOnly.features, created.OrganizationID, sso.ProviderID(provider),
				organization.CascadeID(reply.Cascade.ID), reply.Cascade.Generation, auditAuth, authorizationConfig.Signing,
				func() reference.FeatureSet {
					return compose(string(created.OrganizationID), policy, false, false, "selected").features
				})
			if authorizationCacheSelected {
				scope := reference.SSOProviderDeletionAuthorizationScope{Authentication: auditAuth, Network: netip.MustParseAddr("127.0.0.1"),
					ProviderID: sso.ProviderID(provider), CascadeID: organization.CascadeID(reply.Cascade.ID), Generation: reply.Cascade.Generation}
				apply := func(features reference.FeatureSet) (ssopg.ProviderDeletionAuthorizationCacheApplicationResult, error) {
					port, err := features.SSOProviderDeletionAuthorizationCache()
					if err != nil {
						return ssopg.ProviderDeletionAuthorizationCacheApplicationResult{}, err
					}
					return port.Apply(ctx, scope, "")
				}
				preserved := referenceAuthorizationCachePreserved(t, ctx, f)
				if cacheReplyLoss != nil {
					visibleBefore := state()
					proveReferenceAuthorizationCacheLostReply(t, ctx, f, scope, cacheReplyLoss, selectedWarm,
						func() (ssopg.ProviderDeletionAuthorizationCacheApplicationResult, error) {
							return apply(selected.features)
						})
					if visibleAfter := state(); visibleAfter.cascadeState != "pending" || !reflect.DeepEqual(visibleAfter, visibleBefore) {
						t.Fatal("lost cache reply hid or advanced the original pending provider cleanup")
					}
					// Reconnect with a genuinely fresh TLS native client and rebuild
					// the public graph over the original primary/projection scope.
					// The successful retry below must create/recover only its original
					// native receipt; no failed-command selector is invented.
					deps.OrganizationRoleProjectionClient = referenceAuthorizationCacheClient(t, newReferenceSessionCacheProof(t))
					selected = compose(string(created.OrganizationID), policy, false, false, "selected")
				}
				cacheApplied := proveReferenceAuthorizationCacheAcknowledgement(t, ctx, selected.features, created.OrganizationID, applicationAuth,
					scope.CascadeID, scope.Generation, selectedWarm, unrelatedWarm, cacheConfig.Signing.Keys[9],
					func() (ssopg.ProviderDeletionAuthorizationCacheApplicationResult, error) {
						return apply(selected.features)
					},
					func() (ssopg.ProviderDeletionAuthorizationCacheApplicationResult, error) {
						return apply(compose(string(created.OrganizationID), policy, false, false, "selected").features)
					})
				assertReferenceAuthorizationCacheOnlyApplied(t, ctx, f, scope, cacheApplied, preserved)
			}
		}
		if providerConnections.Load() != 0 {
			t.Fatal("organization retirement or application contacted the configured provider")
		}
	}
}

func installReferenceSSOProviderDeletionOrganizationIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("organization retirement initialized without the published concurrent index")
	}
	source, err := stores.SSOProviderDeletionOrganizationIndexMigrations(ctx)
	if err != nil {
		t.Fatal("select native organization retirement inventory index", err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.SSOProviderDeletionOrganizationIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install published inventory index with its native transaction mode", err)
	}
}

func enableReferenceSSOProviderDeletionOrganizationFixture(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies,
	setup *ssopg.ProviderService, org organization.ID, provider string, proof organization.DomainProof,
) {
	t.Helper()
	scoped, err := setup.ForOrganization(string(org))
	if err != nil {
		t.Fatal(err)
	}
	policy := referenceEnterpriseOIDCPolicy{}
	credentials, err := ssopg.NewProviderCredentialsService(scoped, ssopg.ProviderCredentialsConfig{
		Authorization: policy, IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	credential, _, _ := referenceSSOProviderCredentialsReference(t, ctx, deps, string(org), provider, 1, 1, time.Minute)
	rotated, err := credentials.ProviderCredentialsRotate(ctx, sso.ProviderCredentialsRotateRequest{
		ProviderID: provider, ExpectedVersion: 1, CommandID: enterpriseCommand(t), CredentialReference: credential, OverlapPolicy: sso.NewNoCredentialOverlapPolicy(),
	})
	if err != nil || rotated.Version != 2 || rotated.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("install original provider credentials through its native owner", err)
	}
	scoped, err = scoped.WithProviderEnableAuthorization(policy)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := scoped.ObserveProviderCredentialCheckpoint(ctx, provider, 2)
	if err != nil {
		t.Fatal(err)
	}
	enabled, err := scoped.ProviderEnable(ctx, sso.ProviderEnableRequest{
		ProviderID: provider, ExpectedVersion: 2, CredentialCheckpoint: checkpoint,
		DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(proof), ProofVersion: proof.ProofVersion},
		IdempotencyKey:        enterpriseKey(t, "provider-deletion-enable"),
	})
	if err != nil || !enabled.Provider.Enabled || enabled.Provider.Version != 3 || enabled.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("enable the real predecessor through its native current domain and credential authority", err)
	}
}

type referenceSSOProviderDeletionSnapshot struct {
	enabled                                                                         bool
	version, organizationVersion, generation, cascadeState, command                 string
	cascadeID                                                                       []byte
	commands, keys, effects, cascades, consumers, pending, audits, events, terminal int64
}

func referenceSSOProviderDeletionState(t *testing.T, ctx context.Context, f liveStores, org, provider string) referenceSSOProviderDeletionSnapshot {
	t.Helper()
	var out referenceSSOProviderDeletionSnapshot
	err := f.pool.Raw().QueryRow(ctx, `SELECT p.enabled,p.metadata_version::text,o.version::text,p.deletion_cascade_id,
 COALESCE(c.generation::text,''),COALESCE(c.state,''),COALESCE(c.command_id,''),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.provider.delete'),
 (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND route_id='identity.sso.provider.delete'),
 (SELECT count(*) FROM sso_providers.command_effects WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3),
 (SELECT count(*) FROM sso_providers.provider_deletion_cascades d JOIN sso_providers.command_effects e ON e.command_id=d.command_id WHERE e.tenant_id=$1 AND e.organization_id=$2 AND e.provider_id=$3),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=p.deletion_cascade_id),
 (SELECT count(*) FROM sso_providers.provider_deletion_consumers u WHERE u.cascade_id=p.deletion_cascade_id AND u.state='pending'),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider.delete' AND outcome=1 AND subject_id=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.purpose='identity.sso.provider.delete'),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='enterprise_provider.deleted.v1')
 FROM sso_providers.providers p JOIN organization.organizations o USING(tenant_id,organization_id)
 LEFT JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`, otpTenant, org, provider).Scan(
		&out.enabled, &out.version, &out.organizationVersion, &out.cascadeID, &out.generation, &out.cascadeState, &out.command,
		&out.commands, &out.keys, &out.effects, &out.cascades, &out.consumers, &out.pending, &out.audits, &out.events, &out.terminal)
	if err != nil {
		t.Fatal("read exact pending provider-deletion state and atomic effects", err)
	}
	return out
}
