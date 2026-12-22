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
	"github.com/faustbrian/go-authorization/v3/acl"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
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

func TestReferencePostgresSSOProviderUpdateHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderUpdateHTTPS: true})
}

type referenceSSOProviderUpdateSetupPolicy struct{}

func (referenceSSOProviderUpdateSetupPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if dc.PolicyRevision == 9 && dc.Request.Tenant == otpTenant && dc.Request.Subject.Kind == authorization.SubjectUser {
		switch dc.Request.Action {
		case "identity.sso.provider.update", "identity.sso.provider.update.recover":
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (referenceEnterpriseOIDCPolicy{allowOAuth2: true, allowSAML: true}).Decide(ctx, dc)
}

// The policy owns a fixed ACL and its real activation deadline. The epoch is
// read independently from the original native session before this owner exists.
type referenceSSOProviderUpdateAuthorization struct {
	policy authorization.Service
	epoch  uint64
	until  time.Time
}

func (p referenceSSOProviderUpdateAuthorization) ObserveProviderUpdateAuthorization(ctx context.Context, dc authorization.DecisionContext, expectedEpoch uint64) (ssopg.ProviderUpdateAuthorizationEvidence, error) {
	decision, err := p.policy.Decide(ctx, dc)
	if err != nil {
		return ssopg.ProviderUpdateAuthorizationEvidence{}, err
	}
	if expectedEpoch != p.epoch {
		decision.Outcome = authorization.Deny
	}
	return ssopg.ProviderUpdateAuthorizationEvidence{Context: dc.Clone(), Decision: decision, ActorAuthorizationVersion: p.epoch, ValidUntil: p.until}, nil
}

func referenceSSOProviderUpdatePolicy(t *testing.T, actor identity.UserID, org organization.ID, epoch uint64, until time.Time) referenceSSOProviderUpdateAuthorization {
	t.Helper()
	grants, err := acl.New([]acl.Entry{{ID: "reference-provider-settings-owner", Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)},
		Action:  "org:sso-write", ResourceType: "organization", ResourceID: authorization.ResourceID(org), Effect: authorization.Allow}})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides,
		authorization.PolicyDefinition{ID: "reference-provider-settings-window", ActiveUntil: until, Evaluator: grants})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := authorization.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	return referenceSSOProviderUpdateAuthorization{policy: policy, epoch: epoch, until: until}
}

const referenceSSOProviderUpdateSAMLOrigin = identityhttp.Origin("https://provider-settings-sp.example")

func proveReferenceSSOProviderUpdateHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase, origin string, cookies []*http.Cookie, csrf string,
) {
	t.Helper()
	if len(cookies) != 1 || !cookies[0].HttpOnly || csrf == "" {
		t.Fatal("provider settings require the genuine original browser cookie and synchronizer")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("parse original browser token")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("original browser session is not current", err)
	}
	actor, err := read.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	ownerFixture := referenceEnforcementAdminFixture{configuration: c, owner: actor.UserID}
	bearer := ownerFixture.enforcementProviderBearer(t, ctx, f, features)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
		IdempotencyKey: enterpriseKey(t, "provider-settings-organization"), Name: "Provider settings", Slug: "provider-settings", CorrelationID: "provider-settings-organization"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID == "" {
		t.Fatal("real signed-in owner did not create its native organization", err)
	}
	read, err = sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("organization creation lost the original browser session", err)
	}
	actor, err = read.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := actor.Authority.Bindings()
	if err != nil || authority.Authorization.Version == 0 {
		t.Fatal("original actor has no independently observed native authorization epoch", err)
	}
	var now time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	api := httptest.NewUnstartedServer(nil)
	t.Cleanup(api.Close)
	selectedOrigin := "https://" + api.Listener.Addr().String()
	c.SSOProviderUpdate = &reference.SSOProviderUpdateConfiguration{TenantID: otpTenant, OrganizationID: string(created.OrganizationID),
		PolicyID: "reference-provider-settings", KeyReference: "issue-envelope",
		Authorization:     referenceSSOProviderUpdatePolicy(t, actor.UserID, created.OrganizationID, authority.Authorization.Version, now.Add(2*time.Minute)),
		SAMLTrustedOrigin: referenceSSOProviderUpdateSAMLOrigin}
	c.HTTPOrganization, c.HTTPDirectorySync = nil, nil
	c.HTTPSSOProviderUpdate = &reference.HTTPSSOProviderUpdateConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(selectedOrigin)},
		AdminNamespace: "reference-provider-settings", AdminKey: [32]byte{0xd7}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("healthy provider settings unexpectedly exhausted administrative admission")
			return ctx.Err()
		}}
	stores, selected := composeReferenceAPIKeyGraph(t, c, deps, workers)
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"organization/postgres", "sso/postgres"})
	apply.CommandID = enterpriseCommand(t)
	apply.IdempotencyKey = enterpriseKey(t, "provider-settings-migrations")
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("apply actual selected provider settings migrations", err)
	}
	if err := selected.Initialize(ctx); err != nil {
		t.Fatal("initialize actual provider settings graph", err)
	}
	server, err := reference.NewServer(config, deps, selected)
	if err != nil {
		t.Fatal("compose actual browser provider settings server", err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("provider settings graph is not ready", ready.Failures)
	}
	api.Config.Handler = server.Handler()
	api.StartTLS()
	client := api.Client()
	client.Timeout = 5 * time.Second
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	setup := referenceSSOProviderUpdateSetup(t, f, c, deps, bearer)
	type result struct {
		status int
		body   []byte
	}
	post := func(client *http.Client, base, key, proof string, body []byte) result {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/sso/provider/update", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		requestOrigin := origin
		if base == api.URL {
			requestOrigin = selectedOrigin
		}
		request.Header.Set("Origin", requestOrigin)
		request.Header.Set("X-CSRF-Token", proof)
		request.Header.Set("Idempotency-Key", key)
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("real HTTPS provider settings request", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || response.TLS == nil || !response.TLS.HandshakeComplete {
			t.Fatal("provider settings response lost bounded TLS ownership", readErr, closeErr)
		}
		if response.StatusCode != http.StatusNotFound && (response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "") {
			t.Fatal("provider settings cached or issued browser credentials")
		}
		for _, secret := range []string{cookies[0].Value, csrf, proof} {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("provider settings disclosed original browser custody")
			}
		}
		return result{status: response.StatusCode, body: data}
	}
	var lastProvider, lastKey string
	var lastBody []byte
	for _, protocol := range []string{"oidc", "oauth2"} {
		t.Run(protocol, func(t *testing.T) {
			provider := referenceSSOProviderUpdateRegister(t, ctx, setup, string(created.OrganizationID), protocol)
			issuer := "https://" + protocol + "-settings-idp.example"
			intent := func(version uint64, suffix string) []byte {
				t.Helper()
				configuration := map[string]any{"protocol": protocol, "authorizationEndpoint": issuer + "/authorize-" + suffix, "tokenEndpoint": issuer + "/token-" + suffix}
				if protocol == "oidc" {
					configuration["issuer"], configuration["jwksURI"] = issuer, issuer+"/keys-"+suffix
				} else {
					configuration["identityEndpoint"] = issuer + "/identity-" + suffix
				}
				wire, err := json.Marshal(map[string]any{"providerID": provider, "expectedVersion": version, "configuration": configuration,
					"mapping": map[string]any{"version": version + 1, "subjectClaim": "sub", "displayNameClaim": "display_name"}})
				if err != nil {
					t.Fatal(err)
				}
				return wire
			}
			body, key := intent(1, "first"), "provider-settings-"+protocol+"-first"
			if out := post(originalClient, originalBase, key, csrf, body); out.status != http.StatusNotFound {
				t.Fatal("unselected graph exposed provider settings", out.status)
			}
			before := referenceSSOProviderUpdateState(t, ctx, f, provider)
			wrong, err := session.NewCSRFToken()
			if err != nil {
				t.Fatal(err)
			}
			wrongWire, err := wrong.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			if out := post(client, api.URL, key, wrongWire, body); out.status != http.StatusForbidden {
				t.Fatal("wrong original-cookie synchronizer obtained settings authority", out.status)
			}
			if after := referenceSSOProviderUpdateState(t, ctx, f, provider); !reflect.DeepEqual(before, after) {
				t.Fatal("wrong synchronizer changed provider or retained update effects")
			}
			first := post(client, api.URL, key, csrf, body)
			var reply struct {
				ProviderID     string `json:"providerID"`
				Version        uint64 `json:"version"`
				MappingVersion uint64 `json:"mappingVersion"`
				Completion     struct {
					CommandID identity.CommandID `json:"commandID"`
					Outcome   string             `json:"outcome"`
				} `json:"completion"`
			}
			if first.status != http.StatusOK || json.Unmarshal(first.body, &reply) != nil || reply.ProviderID != provider || reply.Version != 2 || reply.MappingVersion != 2 || reply.Completion.CommandID == "" || reply.Completion.Outcome != "committed" {
				t.Fatal("real browser settings did not commit its exact disabled successor", first.status)
			}
			committed := referenceSSOProviderUpdateState(t, ctx, f, provider)
			if committed.MetadataVersion != "2" || committed.MappingVersion != "2" || committed.Commands != before.Commands+1 || committed.Effects != before.Effects+1 || committed.Audits != before.Audits+1 || committed.Events != before.Events+1 {
				t.Fatal("browser settings did not atomically retain one native command, effect, audit and event")
			}
			if retry := post(client, api.URL, key, csrf, body); retry.status != http.StatusOK || !bytes.Equal(first.body, retry.body) {
				t.Fatal("same-key browser settings changed its original successful result", retry.status)
			}
			if after := referenceSSOProviderUpdateState(t, ctx, f, provider); !reflect.DeepEqual(committed, after) {
				t.Fatal("same-key browser settings repeated protected provider state or effects")
			}
			if out := post(client, api.URL, key, csrf, intent(1, "different")); out.status != http.StatusConflict {
				t.Fatal("changed same-key settings intent reused original command", out.status)
			}
			if after := referenceSSOProviderUpdateState(t, ctx, f, provider); !reflect.DeepEqual(committed, after) {
				t.Fatal("changed same-key intent changed provider state or effects")
			}
			if out := post(client, api.URL, "provider-settings-"+protocol+"-next", csrf, intent(2, "next")); out.status != http.StatusOK {
				t.Fatal("later exact-version browser settings successor failed", out.status)
			}
			later := referenceSSOProviderUpdateState(t, ctx, f, provider)
			if later.MetadataVersion != "3" || later.MappingVersion != "3" || later.Commands != committed.Commands+1 || later.Effects != committed.Effects+1 || later.Audits != committed.Audits+1 || later.Events != committed.Events+1 {
				t.Fatal("later settings successor lost native atomic effects")
			}
			if retry := post(client, api.URL, key, csrf, body); retry.status != http.StatusOK || !bytes.Equal(first.body, retry.body) {
				t.Fatal("later provider state changed the original keyed result", retry.status)
			}
			if after := referenceSSOProviderUpdateState(t, ctx, f, provider); !reflect.DeepEqual(later, after) {
				t.Fatal("historical keyed replay overwrote the latest provider state")
			}
			current, err := setup.ProviderGet(ctx, sso.ProviderGetRequest{OrganizationID: string(created.OrganizationID), ProviderID: sso.ProviderID(provider)})
			if err != nil || current.Provider.Enabled || current.Provider.Version != 3 || current.Provider.MappingVersion != 3 || current.Provider.Protocol != protocol {
				t.Fatal("native provider reader lost the real disabled settings successor", err)
			}
			lastProvider, lastKey, lastBody = provider, key, body
		})
	}
	t.Run("saml", func(t *testing.T) {
		samlSetup, provider := referenceSSOProviderEnableSAMLRegister(t, ctx, f, c, deps, bearer, created.OrganizationID, string(referenceSSOProviderUpdateSAMLOrigin), "provider-settings-saml.example.invalid")
		intent := func(version uint64, endpoint string, extra map[string]any) []byte {
			t.Helper()
			configuration := map[string]any{"protocol": "saml", "redirectEndpoint": endpoint}
			for name, value := range extra {
				configuration[name] = value
			}
			wire, err := json.Marshal(map[string]any{"providerID": provider, "expectedVersion": version, "configuration": configuration,
				"mapping": map[string]any{"version": version + 1, "subjectClaim": "name_id", "displayNameClaim": "display_name"}})
			if err != nil {
				t.Fatal(err)
			}
			return wire
		}
		before := referenceSSOProviderUpdateState(t, ctx, f, provider)
		if out := post(client, api.URL, "provider-settings-saml-certificates", csrf, intent(1, "https://saml-enable-idp.example/next-login", map[string]any{"signingCertificates": []string{"AQID"}})); out.status != http.StatusBadRequest {
			t.Fatal("SAML settings accepted pinned certificate material", out.status)
		}
		if after := referenceSSOProviderUpdateState(t, ctx, f, provider); !reflect.DeepEqual(before, after) {
			t.Fatal("refused SAML trust material changed provider state")
		}
		body, key := intent(1, "https://saml-enable-idp.example/next-login", nil), "provider-settings-saml-first"
		first := post(client, api.URL, key, csrf, body)
		var reply struct {
			ProviderID     string `json:"providerID"`
			Version        uint64 `json:"version"`
			MappingVersion uint64 `json:"mappingVersion"`
		}
		if first.status != http.StatusOK || json.Unmarshal(first.body, &reply) != nil || reply.ProviderID != provider || reply.Version != 2 || reply.MappingVersion != 2 {
			t.Fatal("browser settings did not update the disabled SAML provider", first.status, string(first.body))
		}
		committed := referenceSSOProviderUpdateState(t, ctx, f, provider)
		if committed.MetadataVersion != "2" || committed.MappingVersion != "2" || committed.Commands != before.Commands+1 || committed.Effects != before.Effects+1 || committed.Audits != before.Audits+1 || committed.Events != before.Events+1 {
			t.Fatal("SAML settings did not atomically retain one native command, effect, audit and event")
		}
		if retry := post(client, api.URL, key, csrf, body); retry.status != http.StatusOK || !bytes.Equal(first.body, retry.body) {
			t.Fatal("same-key SAML settings changed its original result", retry.status)
		}
		current, err := samlSetup.ProviderGet(ctx, sso.ProviderGetRequest{OrganizationID: string(created.OrganizationID), ProviderID: sso.ProviderID(provider)})
		if err != nil || current.Provider.Enabled || current.Provider.Version != 2 || current.Provider.Protocol != "saml" {
			t.Fatal("native provider reader lost the SAML settings successor", err)
		}
		// Generic settings stay disabled-only. The enabled installation is
		// marked directly here; native enablement and its refusal are proven
		// against real enablement in the go-sso/postgres SAML update tests.
		if tag, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers SET enabled=true,enablement_proof=$2,enablement_credential_generation=1 WHERE provider_id=$1 AND metadata_version=2 AND NOT enabled`,
			provider, []byte("enabled-installation-marker")); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("mark the SAML provider enabled", err)
		}
		enabled := referenceSSOProviderUpdateState(t, ctx, f, provider)
		if out := post(client, api.URL, "provider-settings-saml-enabled", csrf, intent(2, "https://saml-enable-idp.example/enabled-login", nil)); out.status != http.StatusBadRequest {
			t.Fatal("browser settings updated an enabled SAML provider", out.status)
		}
		if after := referenceSSOProviderUpdateState(t, ctx, f, provider); !reflect.DeepEqual(enabled, after) {
			t.Fatal("refused enabled SAML settings changed provider state or effects")
		}
		// Remove the marker so no later routing can observe a fake enablement.
		if tag, err := f.pool.Raw().Exec(ctx, `UPDATE sso_providers.providers SET enabled=false,enablement_proof=NULL,enablement_credential_generation=NULL WHERE provider_id=$1 AND enabled`, provider); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("restore the marked SAML provider to disabled", err)
		}
	})
	if t.Failed() {
		return
	}
	beforeRevocation := referenceSSOProviderUpdateState(t, ctx, f, lastProvider)
	proof, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	id := enterpriseCommand(t)
	signedOut, err := sessions.SignOut(ctx, session.SignOutRequest{TenantID: otpTenant, CommandID: id, CorrelationID: string(id), Transport: session.CredentialCookie, Credential: credential}, proof)
	if err != nil || !signedOut.SignedOut || signedOut.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("native owner did not withdraw original browser session authority", err)
	}
	if out := post(client, api.URL, lastKey, csrf, lastBody); out.status != http.StatusForbidden {
		t.Fatal("withdrawn current browser authority recovered a historical settings result", out.status)
	}
	if after := referenceSSOProviderUpdateState(t, ctx, f, lastProvider); !reflect.DeepEqual(beforeRevocation, after) {
		t.Fatal("withdrawn current authority changed provider state or update effects")
	}
}

func referenceSSOProviderUpdateSetup(t *testing.T, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, bearer auth.BearerCredential) *ssopg.ProviderService {
	t.Helper()
	setup, err := referenceSSOProviderNativeSetup(t, f, c, deps, bearer).WithOAuthRegistration()
	if err != nil {
		t.Fatal(err)
	}
	return setup
}

func referenceSSOProviderNativeSetup(t *testing.T, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, bearer auth.BearerCredential) *ssopg.ProviderService {
	t.Helper()
	native := c.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	sessions, err := sessionpg.NewSessionService(f.pool, sessionpg.SessionServiceConfig{Repository: native.Execution.Repository,
		Profile: c.PasswordSignin.Native.Profile, Validation: validation})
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
	query := c.OTP.RequestKeys.Policy
	coordinator := c.OTP.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	setup, err := ssopg.NewProviderService(f.pool, ssopg.ProviderServiceConfig{Clock: native.Execution.Clock, MaximumDuration: 4 * time.Second,
		Sessions: sessions, Session: native.Execution.Repository, Profile: c.PasswordSignin.Native.Profile,
		LookupKeys:    map[uint32]session.DigestKey{enterpriseLookupVersion(t, validation.LookupKeys[0]): validation.LookupKeys[0]},
		Organizations: organizations, Authorization: native.Execution.Authorization, PolicyID: "reference-provider-settings", PolicyVersion: 9,
		Counters: counters, RequestKeys: c.OTP.RequestKeys, Coordinator: coordinator, Envelope: crypto, KeyReference: "issue-envelope"},
		organization.Authentication{TenantID: otpTenant, Bearer: bearer}, "127.0.0.1")
	if err != nil {
		t.Fatal("compose genuine bearer-only native provider registration", err)
	}
	return setup
}

func referenceSSOProviderUpdateRegister(t *testing.T, ctx context.Context, setup *ssopg.ProviderService, org, protocol string) string {
	t.Helper()
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	var result sso.ProviderRegisterOidcResult
	issuer := "https://" + protocol + "-settings-idp.example"
	if protocol == "oidc" {
		metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: issuer,
			AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys"})
		if err != nil {
			t.Fatal(err)
		}
		result, err = setup.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: org, CommandID: enterpriseCommand(t),
			Issuer: issuer, StaticMetadata: metadata, Mapping: mapping, Domains: []string{"oidc-settings.example.invalid"},
			IdempotencyKey: enterpriseKey(t, "provider-settings-register-oidc")})
	} else {
		endpoint := func(path string) url.URL {
			t.Helper()
			parsed, err := url.Parse(issuer + path)
			if err != nil {
				t.Fatal(err)
			}
			return *parsed
		}
		proof, proofErr := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 1, Issuer: issuer,
			SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailUnverified})
		if proofErr != nil {
			t.Fatal(proofErr)
		}
		registered, registerErr := setup.ProviderRegisterOauth(ctx, sso.ProviderRegisterOauthRequest{OrganizationID: org, CommandID: enterpriseCommand(t),
			AuthorizationEndpoint: endpoint("/authorize"), TokenEndpoint: endpoint("/token"), IdentityEndpoint: endpoint("/identity"),
			IdentityProofPolicy: proof, Mapping: mapping, Domains: []string{"oauth2-settings.example.invalid"}, IdempotencyKey: enterpriseKey(t, "provider-settings-register-oauth2")})
		result.Provider, err = registered.Provider, registerErr
	}
	if err != nil || result.Provider.ID == "" || result.Provider.Version != 1 || result.Provider.Enabled || result.Provider.Protocol != protocol {
		t.Fatal("genuine native setup did not register a disabled static provider", err)
	}
	return result.Provider.ID
}

type referenceSSOProviderUpdateSnapshot struct {
	MetadataVersion, MappingVersion   string
	Envelope                          []byte
	Commands, Effects, Audits, Events int
}

func referenceSSOProviderUpdateState(t *testing.T, ctx context.Context, f liveStores, provider string) referenceSSOProviderUpdateSnapshot {
	t.Helper()
	var out referenceSSOProviderUpdateSnapshot
	err := f.pool.Raw().QueryRow(ctx, `SELECT metadata_version::text, COALESCE(metadata_mapping_version,mapping_version)::text, metadata_configuration_envelope,
		(SELECT count(*) FROM identity.commands WHERE purpose='identity.sso.provider.update'),
		(SELECT count(*) FROM sso_providers.command_effects),
		(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.update' AND outcome=1),
		(SELECT count(*) FROM public.outbox_messages WHERE topic='sso.provider_updated.v1')
		FROM sso_providers.providers WHERE tenant_id=$1 AND provider_id=$2`, otpTenant, provider).
		Scan(&out.MetadataVersion, &out.MappingVersion, &out.Envelope, &out.Commands, &out.Effects, &out.Audits, &out.Events)
	if err != nil {
		t.Fatal("read exact native settings state and atomic effects", err)
	}
	return out
}
