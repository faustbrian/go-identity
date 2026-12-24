//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-authorization/v3/acl"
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

func TestReferencePostgresSSOProviderCredentialsHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderCredentialsHTTPS: true})
}

type referenceSSOProviderCredentialsAuthorization struct {
	referenceSSOProviderUpdateAuthorization
}

func (p referenceSSOProviderCredentialsAuthorization) ObserveProviderCredentialsAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderCredentialsAuthorizationEvidence, error) {
	observed, err := p.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
	return ssopg.ProviderCredentialsAuthorizationEvidence{Context: observed.Context, Decision: observed.Decision,
		ActorAuthorizationVersion: observed.ActorAuthorizationVersion, ValidUntil: observed.ValidUntil}, err
}

func referenceSSOProviderCredentialsPolicy(t *testing.T, actor identity.UserID, org organization.ID, epoch uint64, until time.Time) referenceSSOProviderCredentialsAuthorization {
	t.Helper()
	grants, err := acl.New([]acl.Entry{{ID: "reference-provider-credentials-owner", Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)},
		Action:  "org:sso-credentials", ResourceType: "organization", ResourceID: authorization.ResourceID(org), Effect: authorization.Allow}})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides,
		authorization.PolicyDefinition{ID: "reference-provider-credentials-window", ActiveUntil: until, Evaluator: grants})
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
	return referenceSSOProviderCredentialsAuthorization{referenceSSOProviderUpdateAuthorization{policy: policy, epoch: epoch, until: until}}
}

func proveReferenceSSOProviderCredentialsHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase, origin string, cookies []*http.Cookie, csrf string,
) {
	t.Helper()
	if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly || csrf == "" {
		t.Fatal("provider credentials require the genuine original browser cookie and synchronizer")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("parse original credential-rotation browser token")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("credential-rotation browser session is not current", err)
	}
	actor, err := read.Session.Bindings()
	if err != nil || actor.Authentication.Proof.Method != "password" {
		t.Fatal("credential-rotation browser lost genuine password provenance", err)
	}
	ownerFixture := referenceEnforcementAdminFixture{configuration: c, owner: actor.UserID}
	bearer := ownerFixture.enforcementProviderBearer(t, ctx, f, features)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
		IdempotencyKey: enterpriseKey(t, "provider-credentials-organization"), Name: "Provider credentials", Slug: "provider-credentials", CorrelationID: "provider-credentials-organization"}, "127.0.0.1")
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
	policy := referenceSSOProviderCredentialsPolicy(t, actor.UserID, created.OrganizationID, authority.Authorization.Version, now.Add(2*time.Minute))
	type graph struct {
		client       *http.Client
		base, origin string
	}
	// The selected graph composes provider lifecycle hooks; the others do not.
	lifecycle := &referenceProviderLifecycleHook{}
	composedHooks := map[string]*ssopg.ProviderHooks{"selected": referenceProviderLifecycleHooks(t, lifecycle)}
	compose := func(org string, authorization referenceSSOProviderCredentialsAuthorization, browser, migrate bool, suffix string, cutover ...bool) graph {
		t.Helper()
		api := httptest.NewUnstartedServer(nil)
		t.Cleanup(api.Close)
		selectedOrigin := "https://" + api.Listener.Addr().String()
		selected := c
		selected.HTTPOrganization, selected.HTTPDirectorySync = nil, nil
		selected.SSOProviderCredentials = &reference.SSOProviderCredentialsConfiguration{TenantID: otpTenant, OrganizationID: org,
			PolicyID: "reference-provider-credentials", KeyReference: "issue-envelope", IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute, Authorization: authorization,
			EnabledCutover: len(cutover) == 1 && cutover[0], Hooks: composedHooks[suffix]}
		selected.HTTPSSOProviderCredentials = nil
		if browser {
			selected.HTTPSSOProviderCredentials = &reference.HTTPSSOProviderCredentialsConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(selectedOrigin)},
				AdminNamespace: "ref-credentials-" + suffix, AdminKey: [32]byte{0xe1}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
					t.Error("healthy credential rotation unexpectedly exhausted administrative admission")
					return ctx.Err()
				}}
		}
		stores, selectedFeatures := composeReferenceAPIKeyGraph(t, selected, deps, workers)
		if migrate {
			apply := applyRequest(t, ctx, stores, []reference.ModuleID{"organization/postgres", "sso/postgres"})
			apply.CommandID, apply.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "provider-credentials-migrations-"+suffix)
			if result, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
				t.Fatal("apply actual selected provider-credentials migrations", err)
			}
		}
		if err := selectedFeatures.Initialize(ctx); err != nil {
			t.Fatal("initialize actual provider-credentials graph", err)
		}
		server, err := reference.NewServer(config, deps, selectedFeatures)
		if err != nil {
			t.Fatal("compose actual browser provider-credentials server", err)
		}
		if ready := server.Readiness(ctx); !ready.Ready {
			t.Fatal("provider-credentials graph is not ready", ready.Failures)
		}
		api.Config.Handler = server.Handler()
		api.StartTLS()
		client := api.Client()
		client.Timeout, client.Jar = 5*time.Second, nil
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return graph{client, api.URL, selectedOrigin}
	}
	nativeOnly := compose(string(created.OrganizationID), policy, false, true, "native")
	cutover := compose(string(created.OrganizationID), policy, true, false, "cutover", true)
	// Cutover itself needs no domain storage. The fixture installs the
	// organization-owned domain history only so it can enable the provider
	// from a real domain proof, taken while the organization is at version 1.
	domainHistory, err := (organizationpg.DomainClaimMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	evidenceHistory, err := (organizationpg.DomainEvidenceMigrationSource{Version: 2}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range append(domainHistory, evidenceHistory...) {
		if _, err := f.pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install the fixture's organization domain history", err)
		}
	}
	ownerFixture.organization = created.OrganizationID
	ownerFixture.activation = &referenceEnforcementActivationFixture{domain: "provider-credentials.example.invalid"}
	domain := ownerFixture.enforcementDomainProof(t, ctx, f, bearer, referenceEnforcementProvisionPolicy{owner: actor.UserID, org: created.OrganizationID})
	selected := compose(string(created.OrganizationID), policy, true, false, "selected")
	foreign := compose("provider-credentials-foreign-organization", policy, true, false, "foreign")
	foreignPolicy := referenceSSOProviderCredentialsPolicy(t, actor.UserID, "provider-credentials-foreign-organization", authority.Authorization.Version, now.Add(2*time.Minute))
	unauthorized := compose(string(created.OrganizationID), foreignPolicy, true, false, "denied")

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
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: idp.URL, AuthorizationEndpoint: idp.URL + "/authorize", TokenEndpoint: idp.URL + "/token", JWKSURI: idp.URL + "/keys"})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := setup.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: string(created.OrganizationID), CommandID: enterpriseCommand(t),
		Issuer: idp.URL, StaticMetadata: metadata, Mapping: mapping, Domains: []string{"provider-credentials.example.invalid"}, IdempotencyKey: enterpriseKey(t, "provider-credentials-register")})
	if err != nil || registered.Provider.Enabled || registered.Provider.Version != 1 || registered.Provider.ID == "" {
		t.Fatal("native owner did not register a disabled static OIDC provider", err)
	}
	provider := registered.Provider.ID
	setup, err = setup.ForOrganization(string(created.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := ssopg.NewProviderCredentialsService(setup, ssopg.ProviderCredentialsConfig{Authorization: referenceEnterpriseOIDCPolicy{}, IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	initial, _, _ := referenceSSOProviderCredentialsReference(t, ctx, deps, string(created.OrganizationID), provider, 1, 1, time.Minute)
	installed, err := credentials.ProviderCredentialsRotate(ctx, sso.ProviderCredentialsRotateRequest{CommandID: enterpriseCommand(t), ProviderID: provider,
		ExpectedVersion: 1, CredentialReference: initial, OverlapPolicy: sso.NewNoCredentialOverlapPolicy()})
	if err != nil || installed.Version != 2 || !installed.Active || installed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native owner did not install the original disabled-provider credential", err)
	}

	state := func() referenceSSOProviderCredentialsSnapshot {
		return referenceSSOProviderCredentialsState(t, ctx, f, string(created.OrganizationID), provider)
	}
	before := state()
	if before.enabled || before.version != "2" || before.generation != "1" || before.credentialVersion != "2" {
		t.Fatal("browser rotation predecessor is not the installed disabled v2 credential")
	}
	_, body, expires := referenceSSOProviderCredentialsReference(t, ctx, deps, string(created.OrganizationID), provider, 2, 2, 3*time.Second)
	type response struct {
		status int
		body   []byte
	}
	post := func(target graph, wire []byte, key, synchronizer string) response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.base+"/v1/sso/provider/credentials-rotate", bytes.NewReader(wire))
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
		out, err := target.client.Do(request)
		if err != nil {
			t.Fatal("real provider-credentials HTTPS request failed", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(out.Body, 4097))
		closeErr := out.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || out.TLS == nil || !out.TLS.HandshakeComplete ||
			len(out.Header.Values("Set-Cookie")) != 0 || out.Header.Get("X-CSRF-Token") != "" || out.Header.Get("Authorization") != "" || out.Header.Get("Location") != "" {
			t.Fatal("provider credentials lost bounded TLS response or issued browser credentials")
		}
		for _, secret := range []string{cookies[0].Value, csrf, synchronizer, key, "issue-envelope", idp.URL} {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("provider credentials disclosed browser custody or private provider input")
			}
		}
		if out.StatusCode != http.StatusNotFound && (out.Header.Get("Content-Type") != "application/json" || out.Header.Get("Cache-Control") != "no-store" || out.Header.Get("X-Content-Type-Options") != "nosniff") {
			t.Fatal("provider credentials returned cacheable or undocumented response metadata")
		}
		return response{out.StatusCode, data}
	}
	const key = "reference-provider-credentials-original"
	for _, target := range []graph{{originalClient, originalBase, origin}, nativeOnly} {
		if out := post(target, body, key, csrf); out.status != http.StatusNotFound || !reflect.DeepEqual(state(), before) {
			t.Fatal("unselected graph exposed browser credential rotation or durable effects", out.status)
		}
	}
	for _, denial := range []struct {
		target graph
		proof  string
	}{{selected, ""}, {foreign, csrf}, {unauthorized, csrf}} {
		if out := post(denial.target, body, key, denial.proof); out.status != http.StatusForbidden || !reflect.DeepEqual(state(), before) {
			t.Fatal("missing custody or foreign organization obtained credential-rotation effects", out.status)
		}
	}
	first := post(selected, body, key, csrf)
	var reply struct {
		ProviderID             string `json:"providerID"`
		Version                uint64 `json:"version"`
		Active                 bool   `json:"active"`
		ReconciliationRequired bool   `json:"reconciliationRequired"`
		Completion             struct {
			CommandID string `json:"commandID"`
			Outcome   string `json:"outcome"`
		} `json:"completion"`
	}
	decoder := json.NewDecoder(bytes.NewReader(first.body))
	decoder.DisallowUnknownFields()
	var fields map[string]json.RawMessage
	if first.status != http.StatusOK || decoder.Decode(&reply) != nil || json.Unmarshal(first.body, &fields) != nil || len(fields) != 5 ||
		reply.ProviderID != provider || reply.Version != 3 || !reply.Active || reply.ReconciliationRequired || reply.Completion.CommandID == "" || reply.Completion.Outcome != "committed" {
		t.Fatal("browser credential rotation did not return the exact safe committed v3 successor", first.status)
	}
	after := state()
	if after.enabled || after.version != "3" || after.generation != "2" || after.credentialVersion != "3" || bytes.Equal(after.envelope, before.envelope) ||
		after.commands != before.commands+1 || after.keys != before.keys+1 || after.effects != before.effects+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("browser credential rotation did not commit exactly one disabled successor and atomic effect set")
	}
	command, err := base64.RawURLEncoding.DecodeString(reply.Completion.CommandID)
	if err != nil {
		t.Fatal("credential completion returned an invalid command identity")
	}
	var audits, events, effects int64
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.tenant_id=$2
  AND r.action='identity.sso.provider.credentials-rotate' AND r.outcome=1 AND r.actor_id=$3 AND r.subject_id=$4),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.command_id=$1 AND b.tenant_id=$2 AND m.topic='sso.provider_credentials_rotated.v1'),
 (SELECT count(*) FROM sso_providers.credential_effects WHERE command_id=$5 AND tenant_id=$2 AND organization_id=$6 AND provider_id=$4)`,
		command, otpTenant, string(actor.UserID), provider, reply.Completion.CommandID, string(created.OrganizationID)).Scan(&audits, &events, &effects)
	if err != nil || audits != 1 || events != 1 || effects != 1 {
		t.Fatal("credential completion did not identify one exact actor-bound audit, rotation event and native effect", err)
	}
	if len(lifecycle.before) != 1 || lifecycle.before[0].Context.OperationID != "identity.sso.provider.credentials-rotate" ||
		string(lifecycle.before[0].Context.CommandID) != reply.Completion.CommandID || len(lifecycle.after) != 1 ||
		lifecycle.after[0].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted {
		t.Fatal("the composed credential rotation did not run Before once and observe its commit")
	}
	if out := post(selected, body, key, csrf); out.status != http.StatusOK || !bytes.Equal(out.body, first.body) || !reflect.DeepEqual(state(), after) {
		t.Fatal("exact original ciphertext/key retry changed the durable successor or response", out.status)
	}
	if len(lifecycle.before) != 1 {
		t.Fatal("a replayed credential rotation ran Before again")
	}
	_, differentCiphertext, _ := referenceSSOProviderCredentialsReference(t, ctx, deps, string(created.OrganizationID), provider, 2, 2, time.Minute)
	if out := post(selected, differentCiphertext, key, csrf); out.status != http.StatusConflict || !reflect.DeepEqual(state(), after) {
		t.Fatal("different authenticated ciphertext reused the original key or changed its successor", out.status)
	}
	if out := post(unauthorized, body, key, csrf); out.status != http.StatusForbidden || !reflect.DeepEqual(state(), after) {
		t.Fatal("currently denied credentials authority recovered a historical result", out.status)
	}
	// Let the original authenticated ingress really expire. Each subsequent
	// request still obtains current browser/CSRF and independent policy evidence.
	timer := time.NewTimer(time.Until(expires.Add(20 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	if out := post(selected, body, key, csrf); out.status != http.StatusOK || !bytes.Equal(out.body, first.body) || !reflect.DeepEqual(state(), after) {
		t.Fatal("expired original ciphertext failed exact retained-key recovery under current browser authority", out.status)
	}
	if out := post(selected, body, "reference-provider-credentials-new-expired", csrf); out.status != http.StatusForbidden || !reflect.DeepEqual(state(), after) {
		t.Fatal("expired original ciphertext with a new key created fresh credential effects", out.status)
	}
	// Enabled immediate cutover: enable the rotated provider from real domain
	// proof, then cut its credential over through the selected browser route.
	// Enabled-immediate is refused for a still-disabled provider.
	_, disabledTarget, _ := referenceSSOProviderCredentialsReference(t, ctx, deps, string(created.OrganizationID), provider, 3, 3, time.Minute)
	disabledTarget = bytes.Replace(disabledTarget, []byte(`{"mode":"none"}`), []byte(`{"mode":"enabled-immediate"}`), 1)
	stillDisabled := state()
	if out := post(cutover, disabledTarget, "reference-provider-credentials-cutover-disabled-provider", csrf); out.status != http.StatusBadRequest || !reflect.DeepEqual(state(), stillDisabled) {
		t.Fatal("enabled cutover replaced a disabled provider's credential", out.status)
	}
	enabler, err := setup.WithProviderEnableAuthorization(referenceEnterpriseOIDCPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := enabler.ObserveProviderCredentialCheckpoint(ctx, provider, 3)
	if err != nil {
		t.Fatal("observe the browser-rotated credential", err)
	}
	enabled, err := enabler.ProviderEnable(ctx, sso.ProviderEnableRequest{ProviderID: provider, ExpectedVersion: 3, CredentialCheckpoint: checkpoint,
		DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(domain), ProofVersion: domain.ProofVersion}, IdempotencyKey: enterpriseKey(t, "provider-credentials-enable")})
	if err != nil || enabled.Completion.Outcome != identity.CommitOutcomeCommitted || !enabled.Provider.Enabled || enabled.Provider.Version != 4 {
		t.Fatal("native owner did not enable the rotated provider", err)
	}
	active := state()
	if !active.enabled || active.version != "4" || active.generation != "2" {
		t.Fatal("enabled predecessor is not the browser-rotated credential")
	}
	_, disabledMode, _ := referenceSSOProviderCredentialsReference(t, ctx, deps, string(created.OrganizationID), provider, 4, 3, time.Minute)
	cutoverBody := bytes.Replace(disabledMode, []byte(`{"mode":"none"}`), []byte(`{"mode":"enabled-immediate"}`), 1)
	if bytes.Equal(cutoverBody, disabledMode) {
		t.Fatal("fixture did not select the enabled overlap mode")
	}
	if out := post(selected, cutoverBody, "reference-provider-credentials-cutover-unselected", csrf); out.status != http.StatusBadRequest || !reflect.DeepEqual(state(), active) {
		t.Fatal("ordinary credentials route accepted enabled cutover", out.status)
	}
	if out := post(cutover, disabledMode, "reference-provider-credentials-cutover-disabled-mode", csrf); out.status != http.StatusBadRequest || !reflect.DeepEqual(state(), active) {
		t.Fatal("disabled-only rotation replaced an enabled provider's credential", out.status)
	}
	const cutoverKey = "reference-provider-credentials-cutover"
	cut := post(cutover, cutoverBody, cutoverKey, csrf)
	reply.Version = 0
	if cut.status != http.StatusOK || json.Unmarshal(cut.body, &reply) != nil || reply.ProviderID != provider || reply.Version != 5 || !reply.Active || reply.ReconciliationRequired || reply.Completion.Outcome != "committed" {
		t.Fatal("selected route did not return the committed enabled successor", cut.status)
	}
	successor := state()
	if !successor.enabled || successor.version != "5" || successor.generation != "3" || successor.credentialVersion != "5" || bytes.Equal(successor.envelope, active.envelope) ||
		successor.commands != active.commands+1 || successor.effects != active.effects+1 || successor.audits != active.audits+1 || successor.events != active.events+1 {
		t.Fatal("enabled cutover did not commit exactly one enabled successor and effect set")
	}
	var enabledGeneration string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT enablement_credential_generation::text FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
		otpTenant, string(created.OrganizationID), provider).Scan(&enabledGeneration); err != nil || enabledGeneration != "3" {
		t.Fatal("enabled installation still admits the predecessor credential generation", enabledGeneration, err)
	}
	if out := post(cutover, cutoverBody, cutoverKey, csrf); out.status != http.StatusOK || !bytes.Equal(out.body, cut.body) || !reflect.DeepEqual(state(), successor) {
		t.Fatal("exact cutover retry changed the successor or response", out.status)
	}
	if out := post(cutover, cutoverBody, "reference-provider-credentials-cutover-stale", csrf); out.status != http.StatusConflict || !reflect.DeepEqual(state(), successor) {
		t.Fatal("stale enabled cutover crossed the current-provider fence", out.status)
	}
	if providerConnections.Load() != 0 {
		t.Fatal("local credential rotation or denial contacted the configured provider")
	}
}

type referenceSSOProviderCredentialsSnapshot struct {
	enabled                                 bool
	version, generation, credentialVersion  string
	envelope, credentialContext             []byte
	commands, keys, effects, audits, events int64
}

func referenceSSOProviderCredentialsState(t *testing.T, ctx context.Context, f liveStores, org, provider string) referenceSSOProviderCredentialsSnapshot {
	t.Helper()
	var out referenceSSOProviderCredentialsSnapshot
	err := f.pool.Raw().QueryRow(ctx, `SELECT p.enabled,p.metadata_version::text,c.generation::text,c.provider_version::text,c.envelope,c.credential_context,
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.provider.credentials-rotate'),
 (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND route_id='identity.sso.provider.credentials-rotate'),
 (SELECT count(*) FROM sso_providers.credential_effects WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.provider.credentials-rotate' AND outcome=1 AND subject_id=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.purpose='identity.sso.provider.credentials-rotate')
 FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`, otpTenant, org, provider).Scan(&out.enabled, &out.version, &out.generation, &out.credentialVersion,
		&out.envelope, &out.credentialContext, &out.commands, &out.keys, &out.effects, &out.audits, &out.events)
	if err != nil {
		t.Fatal("read exact provider credential successor and atomic effects", err)
	}
	return out
}

func referenceSSOProviderCredentialsReference(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies, org, provider string, version, generation uint64, lifetime time.Duration) (sso.EncryptedCredentialReference, []byte, time.Time) {
	t.Helper()
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	binding := sso.CredentialReferenceContext{TenantID: otpTenant, OrganizationID: org, ProviderID: provider, Protocol: "oidc", Purpose: "client-secret",
		Generation: generation, ProviderVersion: version, Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: "issue-envelope", IssuedAt: now, ExpiresAt: now.Add(lifetime)}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 32)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: binding.EnvelopeKeyID, Context: aad})
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	qualified, err := sso.NewEncryptedCredentialReference(ctx, crypto, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"providerID": provider, "expectedVersion": version,
		"credentialReference": map[string]string{"envelope": base64.RawURLEncoding.EncodeToString(wire), "generation": strconv.FormatUint(generation, 10),
			"issuedAt": binding.IssuedAt.Format(time.RFC3339Nano), "expiresAt": binding.ExpiresAt.Format(time.RFC3339Nano)}, "overlapPolicy": map[string]string{"mode": "none"}})
	if err != nil {
		t.Fatal(err)
	}
	return qualified, body, binding.ExpiresAt
}
