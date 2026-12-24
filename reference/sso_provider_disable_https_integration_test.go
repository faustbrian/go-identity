//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresSSOProviderDisableHTTPS(t *testing.T) {
	for _, protocol := range []string{"oidc", "oauth2", "saml"} {
		t.Run(protocol, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderDisableHTTPS: protocol})
		})
	}
}

type referenceSSOProviderDisableSetupPolicy struct{}

func (referenceSSOProviderDisableSetupPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if dc.PolicyRevision == 9 && dc.Request.Tenant == otpTenant && dc.Request.Subject.Kind == authorization.SubjectUser {
		switch dc.Request.Action {
		case "identity.sso.provider.disable", "identity.sso.provider.disable.recover":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (referenceEnterpriseOIDCPolicy{allowOAuth2: true, allowSAML: true}).Decide(ctx, dc)
}

type referenceSSOProviderDisableAuthorization struct {
	referenceSSOProviderUpdateAuthorization
}

func (p referenceSSOProviderDisableAuthorization) ObserveProviderDisableAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderDisableAuthorizationEvidence, error) {
	return p.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
}

func proveReferenceSSOProviderDisableHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase, origin string, cookies []*http.Cookie, csrf, protocol string,
) {
	t.Helper()
	if len(cookies) != 1 || !cookies[0].HttpOnly || csrf == "" {
		t.Fatal("provider disable requires the genuine original browser cookie and synchronizer")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("parse original provider-disable browser token")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("original provider-disable browser session is not current", err)
	}
	actor, err := read.Session.Bindings()
	if err != nil || actor.Authentication.Proof.Method != "password" {
		t.Fatal("provider-disable browser lost genuine password provenance", err)
	}
	ownerFixture := referenceEnforcementAdminFixture{configuration: c, owner: actor.UserID}
	bearer := ownerFixture.enforcementProviderBearer(t, ctx, f, features)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	type graph struct {
		client *http.Client
		base   string
	}
	var samlProfile *ssopg.StaticSAMLLoginProfile
	// Only the selected graph composes provider lifecycle hooks.
	lifecycle := &referenceProviderLifecycleHook{}
	lifecycleHooks := referenceProviderLifecycleHooks(t, lifecycle)
	hooked := map[string]bool{}
	compose := func(org organization.ID, authorization referenceSSOProviderDisableAuthorization, browser, migrate bool, suffix string, api *httptest.Server) graph {
		t.Helper()
		if api == nil {
			api = httptest.NewUnstartedServer(nil)
			t.Cleanup(api.Close)
		}
		selectedOrigin := "https://" + api.Listener.Addr().String()
		selected := c
		selected.HTTPOrganization, selected.HTTPDirectorySync = nil, nil
		if samlProfile != nil {
			referenceSSOProviderDisableSAMLSelection(t, &selected, samlProfile.TrustedOrigin, *samlProfile)
		}
		selected.SSOProviderDisable = &reference.SSOProviderDisableConfiguration{TenantID: otpTenant, OrganizationID: string(org), Protocol: protocol,
			PolicyID: "reference-provider-disable", KeyReference: "issue-envelope", Authorization: authorization}
		if hooked[suffix] {
			selected.SSOProviderDisable.Hooks = lifecycleHooks
		}
		selected.HTTPSSOProviderDisable = nil
		if browser {
			selected.HTTPSSOProviderDisable = &reference.HTTPSSOProviderDisableConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(selectedOrigin)},
				AdminNamespace: "reference-provider-disable-" + suffix, AdminKey: [32]byte{0xdb}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
					t.Error("healthy provider disable unexpectedly exhausted administrative admission")
					return ctx.Err()
				}}
		}
		stores, selectedFeatures := composeReferenceAPIKeyGraph(t, selected, deps, workers)
		if migrate {
			modules := []reference.ModuleID{"organization/postgres", "sso/postgres"}
			if samlProfile != nil {
				modules = append(modules, "identity/postgres", "identity/session/postgres", "identity/risk/postgres")
			}
			apply := applyRequest(t, ctx, stores, modules)
			apply.CommandID = enterpriseCommand(t)
			apply.IdempotencyKey = enterpriseKey(t, "provider-disable-migrations-"+suffix)
			if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
				t.Fatal("apply actual selected provider-disable migrations", err)
			}
		}
		if err := selectedFeatures.Initialize(ctx); err != nil {
			t.Fatal("initialize actual provider-disable graph", err)
		}
		server, err := reference.NewServer(config, deps, selectedFeatures)
		if err != nil {
			t.Fatal("compose actual browser provider-disable server", err)
		}
		if ready := server.Readiness(ctx); !ready.Ready {
			status, statusErr := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"organization/postgres", "sso/postgres", "identity/postgres", "identity/session/postgres", "identity/risk/postgres"}})
			t.Fatalf("provider-disable graph %s is not ready: %v; migration compatibility: %+v (%v)", suffix, ready.Failures, status.Statuses, statusErr)
		}
		api.Config.Handler = server.Handler()
		api.StartTLS()
		client := api.Client()
		client.Timeout = 5 * time.Second
		client.Jar = nil
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return graph{client, api.URL}
	}
	type response struct {
		status int
		body   []byte
	}
	post := func(target graph, proof string, body []byte) response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.base+"/v1/sso/provider/disable", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		requestOrigin := target.base
		if target.base == originalBase {
			requestOrigin = origin
		}
		request.Header.Set("Origin", requestOrigin)
		request.Header.Set("X-CSRF-Token", proof)
		request.Header.Set("Content-Type", "application/json")
		result, err := target.client.Do(request)
		if err != nil {
			t.Fatal("real HTTPS provider-disable request", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(result.Body, 4097))
		closeErr := result.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || result.TLS == nil || !result.TLS.HandshakeComplete {
			t.Fatal("provider disable lost bounded TLS response ownership", readErr, closeErr)
		}
		if result.StatusCode != http.StatusNotFound && result.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("provider disable permitted cached lifecycle authority")
		}
		if len(result.Cookies()) != 0 || result.Header.Get("X-CSRF-Token") != "" || result.Header.Get("Location") != "" || result.Header.Get("Authorization") != "" {
			t.Fatal("provider disable issued credentials or redirected the browser")
		}
		for _, secret := range []string{cookies[0].Value, csrf, proof, "issue-envelope", "disable-idp.example"} {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("provider disable disclosed browser custody or non-public provider configuration")
			}
		}
		return response{result.StatusCode, data}
	}
	type committedProbe struct {
		target   graph
		provider string
		body     []byte
		state    referenceSSOProviderDisableSnapshot
	}
	var committed []committedProbe
	for _, mode := range []sso.ActiveTransactionDispositionMode{sso.ActiveTransactionDrain, sso.ActiveTransactionRevoke} {
		suffix := protocol + "-" + string(mode)
		created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
			IdempotencyKey: enterpriseKey(t, "provider-disable-organization-"+suffix), Name: "Provider disable " + suffix,
			Slug: "provider-disable-" + suffix, CorrelationID: "provider-disable-organization-" + suffix}, "127.0.0.1")
		if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID == "" {
			t.Fatal("real signed-in owner did not create its native organization", err)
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
		policy := referenceSSOProviderDisableAuthorization{referenceSSOProviderUpdatePolicy(t, actor.UserID, created.OrganizationID, authority.Authorization.Version, now.Add(2*time.Minute))}
		nativeOnly := compose(created.OrganizationID, policy, false, true, suffix+"-native", nil)
		ownerFixture.organization = created.OrganizationID
		ownerFixture.activation = &referenceEnforcementActivationFixture{domain: suffix + ".example.invalid"}
		domain := ownerFixture.enforcementDomainProof(t, ctx, f, bearer, referenceEnforcementProvisionPolicy{owner: actor.UserID, org: created.OrganizationID})
		var setup *ssopg.ProviderService
		var provider string
		var samlServer *httptest.Server
		if protocol == "saml" {
			samlServer = httptest.NewUnstartedServer(nil)
			t.Cleanup(samlServer.Close)
			spOrigin := "https://" + samlServer.Listener.Addr().String()
			setup, provider = referenceSSOProviderDisableSAMLEnable(t, ctx, f, c, deps, bearer, created.OrganizationID, spOrigin, domain)
			samlProfile = &ssopg.StaticSAMLLoginProfile{OrganizationID: created.OrganizationID, ProviderID: sso.ProviderID(provider), Domain: domain.Domain,
				TrustedOrigin: spOrigin, ProviderVersion: 3, CredentialGeneration: 1, MappingVersion: 1}
		} else {
			setup, provider = referenceSSOProviderDisableEnable(t, ctx, f, c, deps, bearer, created.OrganizationID, protocol, domain)
		}
		intent := func(version uint64, reason string, disposition sso.ActiveTransactionDispositionMode) []byte {
			t.Helper()
			body, err := json.Marshal(map[string]any{"providerID": provider, "expectedVersion": version, "reason": reason, "activeTransactionDisposition": disposition})
			if err != nil {
				t.Fatal(err)
			}
			return body
		}
		body := intent(3, "Retire this provider from new enterprise sign-ins", mode)
		before := referenceSSOProviderDisableState(t, ctx, f, provider)
		if !before.Enabled || before.MetadataVersion != "3" || !before.ProofLinked || !before.CredentialLinked || before.CredentialGeneration != "1" || before.CredentialVersion != "2" {
			t.Fatal("provider-disable fixture was not actually enabled with native domain and credential custody")
		}
		for _, target := range []graph{{originalClient, originalBase}, nativeOnly} {
			if out := post(target, csrf, body); out.status != http.StatusNotFound {
				t.Fatal("default-off or native-only composition exposed browser disable", out.status)
			}
		}
		hooked[suffix] = true
		selected := compose(created.OrganizationID, policy, true, protocol == "saml", suffix, samlServer)
		if protocol == "saml" {
			_, otherProvider := referenceSSOProviderDisableEnable(t, ctx, f, c, deps, bearer, created.OrganizationID, "oidc", domain)
			otherBefore := referenceSSOProviderDisableState(t, ctx, f, otherProvider)
			crossProtocol, err := json.Marshal(map[string]any{"providerID": otherProvider, "expectedVersion": 3,
				"reason": "Retire this provider from new enterprise sign-ins", "activeTransactionDisposition": mode})
			if err != nil {
				t.Fatal(err)
			}
			// The native owner refuses to open OIDC metadata as SAML and does
			// not disclose the reason for the envelope authentication failure.
			if out := post(selected, csrf, crossProtocol); out.status != http.StatusServiceUnavailable || string(bytes.TrimSpace(out.body)) != `{"error":"unavailable"}` {
				t.Fatal("SAML browser selection did not refuse an OIDC provider with the redacted native result", out.status)
			}
			if otherAfter := referenceSSOProviderDisableState(t, ctx, f, otherProvider); !reflect.DeepEqual(otherBefore, otherAfter) {
				t.Fatal("cross-protocol disable changed the OIDC control or protected effects")
			}
			before = referenceSSOProviderDisableState(t, ctx, f, provider)
		}
		wrong, err := session.NewCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		wrongWire, err := wrong.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		if out := post(selected, wrongWire, body); out.status != http.StatusForbidden {
			t.Fatal("wrong original-cookie synchronizer obtained disable authority", out.status)
		}
		otherActor, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		deniedPolicy := referenceSSOProviderDisableAuthorization{referenceSSOProviderUpdatePolicy(t, identity.UserID(otherActor), created.OrganizationID, authority.Authorization.Version, now.Add(2*time.Minute))}
		denied := compose(created.OrganizationID, deniedPolicy, true, false, suffix+"-denied", nil)
		if out := post(denied, csrf, body); out.status != http.StatusForbidden {
			t.Fatal("browser without selected org:sso-write authority obtained disablement", out.status)
		}
		if out := post(selected, csrf, intent(2, "Retire this provider from new enterprise sign-ins", mode)); out.status != http.StatusConflict {
			t.Fatal("browser disabled a stale provider predecessor", out.status)
		}
		if after := referenceSSOProviderDisableState(t, ctx, f, provider); !reflect.DeepEqual(before, after) {
			t.Fatal("denied custody, owner or predecessor changed provider state or protected effects")
		}
		var activeTransactions uint32
		if protocol == "saml" {
			referenceSSOProviderDisableSAMLStart(t, ctx, f, selected.client, selected.base, provider, true)
			activeTransactions = 1
		}
		hookCalls, hookObservations := len(lifecycle.before), len(lifecycle.after)
		first := post(selected, csrf, body)
		var reply struct {
			Deleted                bool   `json:"deleted"`
			Disabled               bool   `json:"disabled"`
			ActiveTransactionCount uint32 `json:"activeTransactionCount"`
			Completion             struct {
				CommandID identity.CommandID `json:"commandID"`
				Outcome   string             `json:"outcome"`
			} `json:"completion"`
		}
		var projection map[string]json.RawMessage
		var completion map[string]json.RawMessage
		if first.status != http.StatusOK || json.Unmarshal(first.body, &reply) != nil || json.Unmarshal(first.body, &projection) != nil || len(projection) != 4 ||
			!reply.Disabled || reply.Deleted || reply.ActiveTransactionCount != activeTransactions || reply.Completion.CommandID == "" || reply.Completion.Outcome != "committed" {
			t.Fatal("real browser disable did not return its exact safe committed result", first.status)
		}
		if len(lifecycle.before) != hookCalls+1 || len(lifecycle.before[hookCalls].Fields) != 4 || lifecycle.field(t, "sso_provider_operation") != "identity.sso.provider.disable" ||
			lifecycle.field(t, "sso_provider_protocol") != protocol || lifecycle.field(t, "sso_provider_id") == "" ||
			lifecycle.field(t, "sso_provider_organization") != string(created.OrganizationID) || len(lifecycle.after) != hookObservations+1 ||
			lifecycle.after[hookObservations].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted || lifecycle.after[hookObservations].Context.CommandID != reply.Completion.CommandID {
			t.Fatal("the composed disable did not run its direct hook once with the four redacted fields and observe the commit")
		}
		for _, field := range []string{"deleted", "disabled", "activeTransactionCount", "completion"} {
			if _, present := projection[field]; !present {
				t.Fatal("browser disable replaced its safe result with an unrelated field")
			}
		}
		if json.Unmarshal(projection["completion"], &completion) != nil || len(completion) != 2 || completion["commandID"] == nil || completion["outcome"] == nil {
			t.Fatal("browser disable disclosed fields beyond the native command and committed outcome")
		}
		after := referenceSSOProviderDisableState(t, ctx, f, provider)
		if after.Enabled || after.MetadataVersion != "4" || after.ProofLinked || after.CredentialLinked ||
			after.Commands != before.Commands+1 || after.Mappings != before.Mappings+1 || after.Effects != before.Effects+1 ||
			after.Dispositions != before.Dispositions+1 || after.Audits != before.Audits+1 || after.Events != before.Events+1 {
			t.Fatal("browser disable did not atomically retain one native command, mapping, disposition, audit and event")
		}
		if after.CredentialGeneration != before.CredentialGeneration || after.CredentialVersion != before.CredentialVersion ||
			!bytes.Equal(after.CredentialEnvelope, before.CredentialEnvelope) || !bytes.Equal(after.CredentialContext, before.CredentialContext) {
			t.Fatal("browser disable changed installed encrypted credential custody")
		}
		proof, err := setup.ProviderGet(ctx, sso.ProviderGetRequest{OrganizationID: string(created.OrganizationID), ProviderID: sso.ProviderID(provider)})
		if err != nil || proof.Provider.ID != provider || proof.Provider.OrganizationID != string(created.OrganizationID) || proof.Provider.Protocol != protocol || proof.Provider.Enabled || proof.Provider.Version != 4 {
			t.Fatal("native reader did not retain the exact disabled same-owner successor", err)
		}
		var storedMode, predecessor, command string
		var count int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT mode,provider_version::text,command_id,active_transaction_count
			FROM sso_providers.provider_login_dispositions WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(created.OrganizationID), provider).
			Scan(&storedMode, &predecessor, &command, &count); err != nil || storedMode != string(mode) || predecessor != "3" || command != string(reply.Completion.CommandID) || count != int(activeTransactions) {
			t.Fatal("durable browser disposition lost exact owner, predecessor, selected mode or original active count", err)
		}
		if protocol == "saml" {
			referenceSSOProviderDisableSAMLStart(t, ctx, f, selected.client, selected.base, provider, false)
		}
		if retry := post(selected, csrf, body); retry.status != http.StatusOK || !bytes.Equal(first.body, retry.body) {
			t.Fatal("canonical browser repeat changed original committed disablement", retry.status)
		}
		otherMode := sso.ActiveTransactionDrain
		if mode == otherMode {
			otherMode = sso.ActiveTransactionRevoke
		}
		for _, changed := range [][]byte{intent(3, "A different lifecycle reason", mode), intent(3, "Retire this provider from new enterprise sign-ins", otherMode), intent(4, "Retire this provider from new enterprise sign-ins", mode)} {
			if out := post(selected, csrf, changed); out.status != http.StatusConflict {
				t.Fatal("changed lifecycle intent or disabled successor obtained original success", out.status)
			}
		}
		if out := post(denied, csrf, body); out.status != http.StatusForbidden {
			t.Fatal("currently denied org:sso-write authority disclosed a historical disable result", out.status)
		}
		if current := referenceSSOProviderDisableState(t, ctx, f, provider); !reflect.DeepEqual(after, current) {
			t.Fatal("browser repeats or rejected current authority repeated protected lifecycle effects")
		}
		repository, err := organizationpg.NewRepository(f.pool, c.Organization.Repository)
		if err != nil {
			t.Fatal(err)
		}
		retained, err := repository.GetDomainProof(ctx, organization.DomainProofKey(domain))
		if err != nil || retained != domain {
			t.Fatal("provider disable changed organization-owned domain evidence", err)
		}
		committed = append(committed, committedProbe{selected, provider, body, after})
	}
	for i := range committed {
		committed[i].state = referenceSSOProviderDisableState(t, ctx, f, committed[i].provider)
	}
	proof, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	id := enterpriseCommand(t)
	signedOut, err := sessions.SignOut(ctx, session.SignOutRequest{TenantID: otpTenant, CommandID: id, CorrelationID: string(id), Transport: session.CredentialCookie, Credential: credential}, proof)
	if err != nil || !signedOut.SignedOut || signedOut.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("native owner did not withdraw original browser session authority", err)
	}
	for _, probe := range committed {
		if out := post(probe.target, csrf, probe.body); out.status != http.StatusForbidden {
			t.Fatal("withdrawn current browser session recovered a historical disable result", out.status)
		}
		if after := referenceSSOProviderDisableState(t, ctx, f, probe.provider); !reflect.DeepEqual(probe.state, after) {
			t.Fatal("withdrawn original session repeated provider lifecycle effects")
		}
	}
}

func referenceSSOProviderDisableEnable(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	bearer auth.BearerCredential, org organization.ID, protocol string, domain organization.DomainProof,
) (*ssopg.ProviderService, string) {
	t.Helper()
	setup, provider := referenceSSOProviderDisablePrepare(t, ctx, f, c, deps, bearer, org, protocol, domain)
	policy := referenceEnterpriseOIDCPolicy{allowOAuth2: protocol == "oauth2"}
	setup, err := setup.WithProviderEnableAuthorization(policy)
	if err != nil {
		t.Fatal(err)
	}
	if protocol == "oauth2" {
		setup, err = setup.WithProviderDisableAuthorization(policy)
		if err != nil {
			t.Fatal(err)
		}
	}
	observe := setup.ObserveProviderCredentialCheckpoint
	if protocol == "oauth2" {
		observe = setup.ObserveOAuth2ProviderCredentialCheckpoint
	}
	checkpoint, err := observe(ctx, provider, 2)
	if err != nil {
		t.Fatal("native installed protocol credential was not observable", err)
	}
	enabled, err := setup.ProviderEnable(ctx, sso.ProviderEnableRequest{ProviderID: provider, ExpectedVersion: 2, CredentialCheckpoint: checkpoint,
		DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(domain), ProofVersion: domain.ProofVersion}, IdempotencyKey: enterpriseKey(t, "disable-enable-"+domain.Domain)})
	if err != nil || enabled.Completion.Outcome != identity.CommitOutcomeCommitted || !enabled.Provider.Enabled || enabled.Provider.Version != 3 || enabled.Provider.Protocol != protocol {
		t.Fatal("native owner did not enable the exact provider from real domain proof and installed credential", err)
	}
	return setup, provider
}

func referenceSSOProviderDisablePrepare(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	bearer auth.BearerCredential, org organization.ID, protocol string, domain organization.DomainProof,
) (*ssopg.ProviderService, string) {
	t.Helper()
	setup := referenceSSOProviderUpdateSetup(t, f, c, deps, bearer)
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	issuer := "https://" + protocol + "-disable-idp.example"
	var provider string
	if protocol == "oidc" {
		metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys"})
		if err != nil {
			t.Fatal(err)
		}
		registered, err := setup.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: string(org), CommandID: enterpriseCommand(t), Issuer: issuer,
			StaticMetadata: metadata, Mapping: mapping, Domains: []string{domain.Domain}, IdempotencyKey: enterpriseKey(t, "disable-register-"+domain.Domain)})
		if err != nil || registered.Provider.Enabled || registered.Provider.Version != 1 || registered.Provider.ID == "" {
			t.Fatal("native owner did not register a disabled OIDC provider", err)
		}
		provider = registered.Provider.ID
	} else {
		endpoint := func(path string) url.URL {
			t.Helper()
			parsed, err := url.Parse(issuer + path)
			if err != nil {
				t.Fatal(err)
			}
			return *parsed
		}
		proof, err := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 1, Issuer: issuer, SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailUnverified})
		if err != nil {
			t.Fatal(err)
		}
		registered, err := setup.ProviderRegisterOauth(ctx, sso.ProviderRegisterOauthRequest{OrganizationID: string(org), CommandID: enterpriseCommand(t),
			AuthorizationEndpoint: endpoint("/authorize"), TokenEndpoint: endpoint("/token"), IdentityEndpoint: endpoint("/identity"), IdentityProofPolicy: proof,
			Mapping: mapping, Domains: []string{domain.Domain}, IdempotencyKey: enterpriseKey(t, "disable-register-"+domain.Domain)})
		if err != nil || registered.Provider.Enabled || registered.Provider.Version != 1 || registered.Provider.ID == "" {
			t.Fatal("native owner did not register a disabled OAuth2 provider", err)
		}
		provider = registered.Provider.ID
	}
	setup, err = setup.ForOrganization(string(org))
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	policy := referenceEnterpriseOIDCPolicy{allowOAuth2: protocol == "oauth2"}
	credentials, err := ssopg.NewProviderCredentialsService(setup, ssopg.ProviderCredentialsConfig{Authorization: policy, IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := sso.CredentialReferenceContext{TenantID: otpTenant, OrganizationID: string(org), ProviderID: provider, Protocol: protocol,
		Purpose: "client-secret", Generation: 1, ProviderVersion: 1, Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: "issue-envelope", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	secretWire, err := secret.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(secretWire)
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
	rotated, err := credentials.ProviderCredentialsRotate(ctx, sso.ProviderCredentialsRotateRequest{CommandID: enterpriseCommand(t), ProviderID: provider, ExpectedVersion: 1,
		CredentialReference: credential, OverlapPolicy: sso.NewNoCredentialOverlapPolicy()})
	if err != nil || rotated.Version != 2 || rotated.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native owner did not install the protocol-bound encrypted credential", err)
	}
	return setup, provider
}

type referenceSSOProviderDisableSnapshot struct {
	Enabled, ProofLinked, CredentialLinked                    bool
	MetadataVersion, CredentialGeneration, CredentialVersion  string
	Envelope, CredentialEnvelope, CredentialContext           []byte
	Commands, Mappings, Effects, Dispositions, Audits, Events int
}

func referenceSSOProviderDisableState(t *testing.T, ctx context.Context, f liveStores, provider string) referenceSSOProviderDisableSnapshot {
	t.Helper()
	var out referenceSSOProviderDisableSnapshot
	err := f.pool.Raw().QueryRow(ctx, `SELECT p.enabled,p.metadata_version::text,p.enablement_proof IS NOT NULL,p.enablement_credential_generation IS NOT NULL,
		COALESCE(p.metadata_configuration_envelope,p.configuration_envelope),c.generation::text,c.provider_version::text,c.envelope,c.credential_context,
		(SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider.disable'),
		(SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.sso.provider.disable'),
		(SELECT count(*) FROM sso_providers.command_effects),
		(SELECT count(*) FROM sso_providers.provider_login_dispositions),
		(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.disable' AND outcome=1),
		(SELECT count(*) FROM public.outbox_messages WHERE topic='enterprise_provider.disabled.v1')
		FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id)
		WHERE p.tenant_id=$1 AND p.provider_id=$2`, otpTenant, provider).
		Scan(&out.Enabled, &out.MetadataVersion, &out.ProofLinked, &out.CredentialLinked, &out.Envelope, &out.CredentialGeneration, &out.CredentialVersion,
			&out.CredentialEnvelope, &out.CredentialContext, &out.Commands, &out.Mappings, &out.Effects, &out.Dispositions, &out.Audits, &out.Events)
	if err != nil {
		t.Fatal("read exact native provider-disable state and atomic effects", err)
	}
	return out
}
