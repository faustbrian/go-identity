//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
	"github.com/faustbrian/go-sso/saml"
)

func TestReferencePostgresSSOProviderEnableHTTPS(t *testing.T) {
	for _, protocol := range []string{"oidc", "oauth2", "saml"} {
		t.Run(protocol, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderEnableHTTPS: true, ssoProviderEnableProtocol: protocol})
		})
	}
}

type referenceSSOProviderEnableAuthorization struct {
	referenceSSOProviderUpdateAuthorization
}

func (p referenceSSOProviderEnableAuthorization) ObserveProviderEnableAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderEnableAuthorizationEvidence, error) {
	return p.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
}

func (p referenceSSOProviderEnableAuthorization) ObserveProviderDisableAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderDisableAuthorizationEvidence, error) {
	return p.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
}

func proveReferenceSSOProviderEnableHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase, origin string, cookies []*http.Cookie, csrf, protocol string,
) {
	t.Helper()
	if protocol != "oidc" && protocol != "oauth2" && protocol != "saml" {
		t.Fatal("provider-enable witness requires one explicit supported protocol")
	}
	if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly || csrf == "" {
		t.Fatal("provider enable requires the genuine original browser cookie and synchronizer")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("parse original provider-enable browser token")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("original provider-enable browser session is not current", err)
	}
	actor, err := read.Session.Bindings()
	if err != nil || actor.Authentication.Proof.Method != "password" {
		t.Fatal("provider-enable browser lost genuine password provenance", err)
	}
	ownerFixture := referenceEnforcementAdminFixture{configuration: c, owner: actor.UserID}
	bearer := ownerFixture.enforcementProviderBearer(t, ctx, f, features)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	createOrganization := func(slug string) organization.ID {
		t.Helper()
		created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
			IdempotencyKey: enterpriseKey(t, slug), Name: slug, Slug: slug, CorrelationID: slug}, "127.0.0.1")
		if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID == "" {
			t.Fatal("real signed-in owner did not create its native organization", err)
		}
		return created.OrganizationID
	}
	trusted := createOrganization("provider-enable-trusted-" + protocol)
	foreign := createOrganization("provider-enable-foreign-" + protocol)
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
	type graph struct {
		client *http.Client
		base   string
		origin string
	}
	trustedPolicy := referenceSSOProviderEnableAuthorization{referenceSSOProviderUpdatePolicy(t, actor.UserID, trusted, authority.Authorization.Version, now.Add(2*time.Minute))}
	foreignPolicy := referenceSSOProviderEnableAuthorization{referenceSSOProviderUpdatePolicy(t, actor.UserID, foreign, authority.Authorization.Version, now.Add(2*time.Minute))}
	compose := func(tenant identity.TenantID, org organization.ID, policy referenceSSOProviderEnableAuthorization, browser, migrate bool, suffix string) graph {
		t.Helper()
		api := httptest.NewUnstartedServer(nil)
		t.Cleanup(api.Close)
		selectedOrigin := "https://" + api.Listener.Addr().String()
		selected := c
		selected.HTTPOrganization, selected.HTTPDirectorySync = nil, nil
		selected.SSOProviderEnable = &reference.SSOProviderEnableConfiguration{TenantID: tenant, OrganizationID: string(org), Protocol: protocol,
			PolicyID: "reference-provider-enable", KeyReference: "issue-envelope", Authorization: policy}
		if protocol == "oauth2" || protocol == "saml" {
			selected.SSOProviderEnable.DisableAuthorization = policy
		}
		if protocol == "saml" {
			selected.SSOProviderEnable.TrustedOrigin = identityhttp.Origin(origin)
		}
		selected.HTTPSSOProviderEnable = nil
		if browser {
			selected.HTTPSSOProviderEnable = &reference.HTTPSSOProviderEnableConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(selectedOrigin)},
				AdminNamespace: "ref-enable-" + protocol + "-" + suffix, AdminKey: [32]byte{0xdc}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
					t.Error("healthy provider-enable journey unexpectedly exhausted administrative admission")
					return ctx.Err()
				}}
		}
		stores, selectedFeatures := composeReferenceAPIKeyGraph(t, selected, deps, workers)
		if migrate {
			apply := applyRequest(t, ctx, stores, []reference.ModuleID{"organization/postgres", "sso/postgres"})
			apply.CommandID = enterpriseCommand(t)
			apply.IdempotencyKey = enterpriseKey(t, "provider-enable-migrations")
			if result, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
				t.Fatal("apply actual selected provider-enable migrations", err)
			}
		}
		if err := selectedFeatures.Initialize(ctx); err != nil {
			t.Fatal("initialize actual provider-enable graph", err)
		}
		server, err := reference.NewServer(config, deps, selectedFeatures)
		if err != nil {
			t.Fatal("compose actual browser provider-enable server", err)
		}
		if ready := server.Readiness(ctx); !ready.Ready {
			t.Fatal("provider-enable graph is not ready", ready.Failures)
		}
		api.Config.Handler = server.Handler()
		api.StartTLS()
		client := api.Client()
		client.Timeout = 5 * time.Second
		client.Jar = nil
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return graph{client, api.URL, selectedOrigin}
	}
	nativeOnly := compose(otpTenant, trusted, trustedPolicy, false, true, "native")
	ownerFixture.organization = trusted
	ownerFixture.activation = &referenceEnforcementActivationFixture{domain: "provider-enable-" + protocol + ".example.invalid"}
	proof := ownerFixture.enforcementDomainProof(t, ctx, f, bearer, referenceEnforcementProvisionPolicy{owner: actor.UserID, org: trusted})
	var provider string
	var samlSetup *ssopg.ProviderService
	if protocol == "saml" {
		samlSetup, provider = referenceSSOProviderEnableSAMLRegister(t, ctx, f, c, deps, bearer, trusted, origin, proof.Domain)
	} else {
		_, provider = referenceSSOProviderDisablePrepare(t, ctx, f, c, deps, bearer, trusted, protocol, proof)
	}
	var otherProvider string
	if protocol == "oauth2" || protocol == "saml" {
		_, otherProvider = referenceSSOProviderDisablePrepare(t, ctx, f, c, deps, bearer, trusted, "oidc", proof)
	}

	type persisted struct {
		enabled, proofLinked, credentialLinked      bool
		version, generation, credentialVersion      string
		commands, mappings, effects, audits, events int64
	}
	state := func() persisted {
		t.Helper()
		var found persisted
		err := f.pool.Raw().QueryRow(ctx, `SELECT p.enabled,p.enablement_proof IS NOT NULL,p.enablement_credential_generation IS NOT NULL,
 p.metadata_version::text,COALESCE(c.generation::text,''),COALESCE(c.provider_version::text,''),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.provider.enable'),
 (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND actor_id=$4 AND route_id='identity.sso.provider.enable'),
 (SELECT count(*) FROM sso_providers.command_effects WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider.enable' AND outcome=1 AND subject_id=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.purpose='identity.sso.provider.enable')
 FROM sso_providers.providers p LEFT JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`, otpTenant, string(trusted), provider, string(actor.UserID)).Scan(
			&found.enabled, &found.proofLinked, &found.credentialLinked, &found.version, &found.generation, &found.credentialVersion,
			&found.commands, &found.mappings, &found.effects, &found.audits, &found.events)
		if err != nil {
			t.Fatal("read narrow provider enablement and atomic effect state", err)
		}
		return found
	}
	before := state()
	if protocol != "saml" && (before.enabled || before.version != "2" || before.proofLinked || before.credentialLinked || before.generation != "1" || before.credentialVersion != "2") {
		t.Fatal("enablement fixture is not a disabled v2 with an installed native credential")
	}
	type response struct {
		status int
		body   []byte
	}
	post := func(target graph, body any, key, synchronizer string) response {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.base+"/v1/sso/provider/enable", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		request.Header.Set("Origin", target.origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
		if synchronizer != "" {
			request.Header.Set("X-CSRF-Token", synchronizer)
		}
		result, err := target.client.Do(request)
		if err != nil {
			t.Fatal("real provider-enable HTTPS request failed", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(result.Body, 4097))
		closeErr := result.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || result.TLS == nil || !result.TLS.HandshakeComplete ||
			len(result.Header.Values("Set-Cookie")) != 0 || result.Header.Get("X-CSRF-Token") != "" || result.Header.Get("Authorization") != "" || result.Header.Get("Location") != "" {
			t.Fatal("provider enable lost bounded TLS response or issued browser credentials")
		}
		for _, secret := range []string{cookies[0].Value, csrf, key, synchronizer, proof.Domain, string(proof.ClaimID), "issue-envelope", protocol + "-disable-idp.example", "saml-enable-idp.example"} {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("provider enable disclosed cookie, key, checkpoint or private provider fields")
			}
		}
		if result.StatusCode != http.StatusNotFound {
			if result.Header.Get("Content-Type") != "application/json" || result.Header.Get("Cache-Control") != "no-store" || result.Header.Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("provider enable returned cacheable or undocumented response metadata")
			}
			if result.StatusCode != http.StatusOK {
				var fields map[string]json.RawMessage
				var code string
				if json.Unmarshal(data, &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code == "" {
					t.Fatal("provider enable denial disclosed success or checkpoint output")
				}
			}
		}
		return response{result.StatusCode, data}
	}
	intent := map[string]any{"providerID": provider, "expectedVersion": 2, "domain": proof.Domain}
	const key = "reference-provider-enable-original"
	for _, target := range []graph{{originalClient, originalBase, origin}, nativeOnly} {
		if out := post(target, intent, key, csrf); out.status != http.StatusNotFound || state() != before {
			t.Fatal("default-off or native-only graph exposed browser enablement", out.status)
		}
	}
	selected := compose(otpTenant, trusted, trustedPolicy, true, false, "selected")
	if protocol == "saml" {
		if before.enabled || before.version != "1" || before.proofLinked || before.credentialLinked || before.generation != "" || before.credentialVersion != "" {
			t.Fatal("SAML registration alone unexpectedly installed credentials or enabled its predecessor")
		}
		registrationIntent := map[string]any{"providerID": provider, "expectedVersion": 1, "domain": proof.Domain}
		out := post(selected, registrationIntent, "provider-enable-registration-alone", csrf)
		// The native predecessor denies a missing installed credential as
		// forbidden. The same browser succeeds only after real signer setup.
		if out.status != http.StatusForbidden || !bytes.Equal(out.body, []byte("{\"error\":\"forbidden\"}\n")) || state() != before {
			t.Fatal("SAML registration alone bypassed native signer readiness", out.status)
		}
		referenceSSOProviderEnableSAMLInstall(t, ctx, samlSetup, deps, trusted, provider)
		before = state()
		if before.enabled || before.version != "2" || before.proofLinked || before.credentialLinked || before.generation != "1" || before.credentialVersion != "2" {
			t.Fatal("SAML enablement fixture is not a disabled v2 with a real installed native SP signing bundle")
		}
		untrustedSelection := map[string]any{"providerID": provider, "expectedVersion": 2, "domain": proof.Domain, "protocol": "oidc"}
		if out := post(selected, untrustedSelection, "provider-enable-untrusted-protocol", csrf); out.status != http.StatusBadRequest || state() != before {
			t.Fatal("browser request selected its own provider protocol or changed the existing wire contract", out.status)
		}
	}
	foreignOrganization := compose(otpTenant, foreign, foreignPolicy, true, false, "foreign-organization")
	foreignTenant := compose("provider-enable-other-tenant", trusted, trustedPolicy, true, false, "foreign-tenant")
	unauthorized := compose(otpTenant, trusted, foreignPolicy, true, false, "unauthorized")
	for _, denial := range []struct {
		name   string
		target graph
		csrf   string
	}{
		{"missing-synchronizer", selected, ""},
		{"foreign-organization", foreignOrganization, csrf},
		{"foreign-tenant", foreignTenant, csrf},
		{"unauthorized", unauthorized, csrf},
	} {
		if out := post(denial.target, intent, "provider-enable-denied-"+denial.name, denial.csrf); out.status != http.StatusForbidden || state() != before {
			t.Fatal(denial.name, "obtained enablement authority or durable effects", out.status)
		}
	}
	if otherProvider != "" {
		otherIntent := map[string]any{"providerID": otherProvider, "expectedVersion": 2, "domain": proof.Domain}
		// A credential from another trusted profile cannot authenticate as the
		// selected protocol. The public denial must not identify its protocol.
		if out := post(selected, otherIntent, "provider-enable-other-protocol", csrf); out.status != http.StatusServiceUnavailable || !bytes.Equal(out.body, []byte("{\"error\":\"unavailable\"}\n")) || state() != before {
			t.Fatal("selected enablement did not privately deny a foreign-profile predecessor", out.status)
		}
		var enabled bool
		var version string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT enabled, metadata_version::text
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(trusted), otherProvider).Scan(&enabled, &version); err != nil || enabled || version != "2" {
			t.Fatal("foreign-profile denial changed the persisted OIDC predecessor", err)
		}
	}
	first := post(selected, intent, key, csrf)
	var reply struct {
		ProviderID string `json:"providerID"`
		Version    uint64 `json:"version"`
		Enabled    bool   `json:"enabled"`
		Completion struct {
			CommandID string `json:"commandID"`
			Outcome   string `json:"outcome"`
		} `json:"completion"`
	}
	var projection map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(first.body))
	decoder.DisallowUnknownFields()
	if first.status != http.StatusOK || decoder.Decode(&reply) != nil || json.Unmarshal(first.body, &projection) != nil || len(projection) != 4 ||
		reply.ProviderID != provider || reply.Version != 3 || !reply.Enabled || reply.Completion.CommandID == "" || reply.Completion.Outcome != "committed" {
		t.Fatal("browser enable did not return the exact safe committed v3 successor", first.status)
	}
	for _, field := range []string{"providerID", "version", "enabled", "completion"} {
		if projection[field] == nil {
			t.Fatal("browser enable omitted its documented safe result")
		}
	}
	after := state()
	if !after.enabled || after.version != "3" || !after.proofLinked || !after.credentialLinked ||
		after.generation != before.generation || after.credentialVersion != before.credentialVersion ||
		after.commands != before.commands+1 || after.mappings != before.mappings+1 || after.effects != before.effects+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("browser enable did not commit exactly one native keyed successor, audit and lifecycle effect")
	}
	command, err := base64.RawURLEncoding.DecodeString(reply.Completion.CommandID)
	if err != nil {
		t.Fatal("browser enable returned an invalid command identity")
	}
	var audits, events, effects int64
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.tenant_id=$2
  AND r.action='identity.sso.provider.enable' AND r.outcome=1 AND r.actor_id=$3 AND r.subject_id=$4),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.command_id=$1 AND b.tenant_id=$2 AND m.topic='sso.provider_enabled.v1'),
 (SELECT count(*) FROM sso_providers.command_effects WHERE command_id=$5 AND tenant_id=$2 AND organization_id=$6 AND provider_id=$4)`,
		command, otpTenant, string(actor.UserID), provider, reply.Completion.CommandID, string(trusted)).Scan(&audits, &events, &effects)
	if err != nil || audits != 1 || events != 1 || effects != 1 {
		t.Fatal("enable completion did not identify one exact actor-bound audit, enable event and native effect", err)
	}
	if retry := post(selected, intent, key, csrf); retry.status != http.StatusOK || !bytes.Equal(retry.body, first.body) || state() != after {
		t.Fatal("exact browser enable retry changed its original response or repeated lifecycle effects", retry.status)
	}
	if out := post(unauthorized, intent, key, csrf); out.status != http.StatusForbidden || state() != after {
		t.Fatal("currently denied org:sso-write authority recovered a historical enable result", out.status)
	}
	changed := map[string]any{"providerID": provider, "expectedVersion": 2, "domain": "different-provider-enable.example.invalid"}
	if out := post(selected, changed, key, csrf); out.status != http.StatusConflict || state() != after {
		t.Fatal("changed domain selector reused the original keyed enablement result", out.status)
	}
	// Ordinary metadata does not project the authoritative domain proof.
	reader := referenceSSOProviderNativeSetup(t, f, c, deps, bearer)
	if protocol == "oauth2" {
		reader, err = reader.WithOAuthRegistration()
		if err != nil {
			t.Fatal(err)
		}
	}
	if protocol == "saml" {
		reader, err = reader.WithSAMLRegistration(origin, saml.ValidateRegistration)
		if err != nil {
			t.Fatal(err)
		}
	}
	observed, err := reader.ProviderGet(ctx, sso.ProviderGetRequest{OrganizationID: string(trusted), ProviderID: sso.ProviderID(provider)})
	if err != nil || observed.Provider.ID != provider || observed.Provider.OrganizationID != string(trusted) || observed.Provider.Protocol != protocol ||
		!observed.Provider.Enabled || observed.Provider.Version != 3 {
		t.Fatal("native reader did not retain the exact ready same-organization successor", err)
	}
	repository, err := organizationpg.NewRepository(f.pool, c.Organization.Repository)
	if err != nil {
		t.Fatal(err)
	}
	if retained, err := repository.GetDomainProof(ctx, organization.DomainProofKey(proof)); err != nil || retained != proof {
		t.Fatal("browser enable changed the independently organization-owned domain proof", err)
	}
	if protocol == "oidc" {
		proveReferenceDirectoryProviderSourceAdoption(t, ctx, f, c, deps, workers, features, bearer,
			auth.NewBearerCredential(cookies[0].Value), trusted, provider, trustedPolicy)
	}
	if protocol == "saml" {
		synchronizer, err := session.ParseCSRFToken(csrf)
		if err != nil {
			t.Fatal(err)
		}
		command := enterpriseCommand(t)
		signedOut, err := sessions.SignOut(ctx, session.SignOutRequest{TenantID: otpTenant, CommandID: command, CorrelationID: string(command), Transport: session.CredentialCookie, Credential: credential}, synchronizer)
		if err != nil || !signedOut.SignedOut || signedOut.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("native owner did not withdraw original SAML enable browser authority", err)
		}
		if out := post(selected, intent, key, csrf); out.status != http.StatusForbidden || state() != after {
			t.Fatal("withdrawn original browser recovered historical SAML enablement or repeated lifecycle effects", out.status)
		}
	}
}

func referenceSSOProviderEnableSAMLRegister(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	bearer auth.BearerCredential, org organization.ID, origin, domain string,
) (*ssopg.ProviderService, string) {
	t.Helper()
	setup, err := referenceSSOProviderNativeSetup(t, f, c, deps, bearer).WithSAMLRegistration(origin, saml.ValidateRegistration)
	if err != nil {
		t.Fatal("select real native SAML registration validation", err)
	}
	idp := newReferenceSAMLIdPFixture(t, time.Now().UTC())
	configuration, err := sso.NewSAMLConfiguration(sso.SAMLConfigurationSpec{EntityID: "https://saml-enable-idp.example",
		RedirectEndpoint: "https://saml-enable-idp.example/login", SigningCertificates: [][]byte{idp.certificateDER}})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "name_id"})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := setup.ProviderRegisterSaml(ctx, sso.ProviderRegisterSamlRequest{OrganizationID: string(org), CommandID: enterpriseCommand(t),
		Configuration: configuration, Mapping: mapping, Domains: []string{domain}, IdempotencyKey: enterpriseKey(t, "provider-enable-saml-register")})
	if err != nil || registered.Completion.Outcome != identity.CommitOutcomeCommitted || registered.Provider.ID == "" || registered.Provider.Protocol != "saml" || registered.Provider.Version != 1 || registered.Provider.Enabled {
		t.Fatal("native owner did not register the exact disabled SAML predecessor", err)
	}
	setup, err = setup.WithSAMLSigningCredentialValidator(saml.ValidateSPSigningCredential)
	if err != nil {
		t.Fatal("select real native SP signing bundle validation", err)
	}
	setup, err = setup.ForOrganization(string(org))
	if err != nil {
		t.Fatal(err)
	}
	return setup, registered.Provider.ID
}

func referenceSSOProviderEnableSAMLInstall(t *testing.T, ctx context.Context, setup *ssopg.ProviderService, deps reference.ReferenceDependencies, org organization.ID, provider string) {
	t.Helper()
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := ssopg.NewProviderCredentialsService(setup, ssopg.ProviderCredentialsConfig{
		Authorization: referenceEnterpriseOIDCPolicy{allowSAML: true}, IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	bundle := referenceSAMLSPCredential(t, ctx, now)
	defer clear(bundle)
	binding := sso.CredentialReferenceContext{TenantID: otpTenant, OrganizationID: string(org), ProviderID: provider, Protocol: "saml",
		Purpose: "sp-signing-key", Generation: 1, ProviderVersion: 1, Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: "issue-envelope",
		IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: bundle, KeyReference: "issue-envelope", Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	clear(bundle)
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	credential, err := sso.NewEncryptedCredentialReference(ctx, crypto, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := credentials.ProviderCredentialsRotate(ctx, sso.ProviderCredentialsRotateRequest{CommandID: enterpriseCommand(t), ProviderID: provider,
		ExpectedVersion: 1, CredentialReference: credential, OverlapPolicy: sso.NewNoCredentialOverlapPolicy()})
	if err != nil || installed.Completion.Outcome != identity.CommitOutcomeCommitted || installed.Version != 2 || !installed.Active {
		t.Fatal("native owner did not install the validated encrypted SAML SP signing bundle", err)
	}
}
