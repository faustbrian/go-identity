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
	"net/url"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresSSOProviderCredentialsOAuth2HTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderCredentialsOAuth2HTTPS: true})
}

func proveReferenceSSOProviderCredentialsOAuth2HTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase, origin string, cookies []*http.Cookie, csrf string,
) {
	t.Helper()
	if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly || csrf == "" {
		t.Fatal("OAuth2 credential rotation requires the genuine original browser cookie and synchronizer")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || current.ValidateAt(time.Now()) != nil {
		t.Fatal("OAuth2 credentials browser session is not current", err)
	}
	actor, err := current.Session.Bindings()
	if err != nil || actor.Authentication.Proof.Method != "password" {
		t.Fatal("OAuth2 credential browser lost its original password provenance", err)
	}
	ownerFixture := referenceEnforcementAdminFixture{configuration: c, owner: actor.UserID}
	bearer := ownerFixture.enforcementProviderBearer(t, ctx, f, features)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
		IdempotencyKey: enterpriseKey(t, "oauth2-provider-credentials-organization"), Name: "OAuth2 provider credentials", Slug: "oauth2-provider-credentials", CorrelationID: "oauth2-provider-credentials"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID == "" {
		t.Fatal("genuine signed-in owner did not create its native organization", err)
	}
	current, err = sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || current.ValidateAt(time.Now()) != nil {
		t.Fatal(err)
	}
	actor, err = current.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := actor.Authority.Bindings()
	if err != nil || authority.Authorization.Version == 0 {
		t.Fatal("OAuth2 credentials owner has no observed authorization epoch", err)
	}
	policy := referenceSSOProviderCredentialsPolicy(t, actor.UserID, created.OrganizationID, authority.Authorization.Version, time.Now().Add(2*time.Minute))
	api := httptest.NewUnstartedServer(nil)
	t.Cleanup(api.Close)
	selectedOrigin := "https://" + api.Listener.Addr().String()
	selected := c
	selected.HTTPOrganization, selected.HTTPDirectorySync = nil, nil
	selected.SSOProviderCredentials = &reference.SSOProviderCredentialsConfiguration{TenantID: otpTenant, OrganizationID: string(created.OrganizationID),
		PolicyID: "reference-provider-credentials-oauth2", KeyReference: "issue-envelope", IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute, Authorization: policy}
	selected.HTTPSSOProviderCredentials = &reference.HTTPSSOProviderCredentialsConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(selectedOrigin)},
		AdminNamespace: "ref-oauth2-credentials", AdminKey: [32]byte{0xe2}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("ordinary OAuth2 credential rotation exhausted administrative admission")
			return ctx.Err()
		}}
	missingNative := selected
	missingNative.SSOProviderCredentials = nil
	if _, err := reference.ComposeStoresWithOAuth2SSOProviderCredentials(missingNative, deps); err == nil {
		t.Fatal("explicit OAuth2 composer accepted missing native credential selection")
	}
	missingHTTP := selected
	missingHTTP.HTTPSSOProviderCredentials = nil
	if _, err := reference.ComposeStoresWithOAuth2SSOProviderCredentials(missingHTTP, deps); err == nil {
		t.Fatal("explicit OAuth2 composer accepted missing HTTP selection")
	}
	stores, err := reference.ComposeStoresWithOAuth2SSOProviderCredentials(selected, deps)
	if err != nil {
		t.Fatal("compose selected genuine OAuth2 credentials graph", err)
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
	workerSet, err := reference.ComposeWorkers(stores, providers, workers...)
	if err != nil {
		t.Fatal(err)
	}
	selectedFeatures, err := reference.ComposeFeatures(stores, providers, workerSet)
	if err != nil {
		t.Fatal(err)
	}
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"organization/postgres", "sso/postgres"})
	apply.CommandID, apply.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "oauth2-provider-credentials-migrations")
	if result, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply selected native provider and incumbent OAuth2 protocol histories", err)
	}
	cutoverDomain := prepareReferenceCutoverDomain(t, ctx, f, &ownerFixture, bearer, actor.UserID, created.OrganizationID, "oauth2-credentials.example.invalid")
	if err := selectedFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(config, deps, selectedFeatures)
	if err != nil {
		t.Fatal(err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("selected OAuth2 credential graph is not ready", ready.Failures)
	}
	api.Config.Handler = server.Handler()
	api.StartTLS()
	client := api.Client()
	client.Timeout, client.Jar = 5*time.Second, nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	var providerConnections atomic.Int64
	idp := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	idp.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			providerConnections.Add(1)
		}
	}
	idp.StartTLS()
	t.Cleanup(idp.Close)
	setup, err := referenceSSOProviderNativeSetup(t, f, c, deps, bearer).WithOAuthRegistration()
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 1, Issuer: idp.URL, SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailUnverified})
	if err != nil {
		t.Fatal(err)
	}
	endpoint := func(path string) url.URL {
		t.Helper()
		out, err := url.Parse(idp.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return *out
	}
	registered, err := setup.ProviderRegisterOauth(ctx, sso.ProviderRegisterOauthRequest{OrganizationID: string(created.OrganizationID), CommandID: enterpriseCommand(t),
		AuthorizationEndpoint: endpoint("/authorize"), TokenEndpoint: endpoint("/token"), IdentityEndpoint: endpoint("/identity"), IdentityProofPolicy: proof, Mapping: mapping,
		Domains: []string{"oauth2-credentials.example.invalid"}, IdempotencyKey: enterpriseKey(t, "oauth2-provider-credentials-register")})
	if err != nil || registered.Provider.Protocol != "oauth2" || registered.Provider.Enabled || registered.Provider.Version != 1 || registered.Provider.ID == "" {
		t.Fatal("native owner did not register a genuine disabled generic OAuth2 provider", err)
	}
	provider := registered.Provider.ID
	setup, err = setup.ForOrganization(string(created.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := ssopg.NewProviderCredentialsService(setup, ssopg.ProviderCredentialsConfig{Authorization: referenceEnterpriseOIDCPolicy{allowOAuth2: true}, IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	initial, _ := referenceSSOProviderCredentialsOAuth2Reference(t, ctx, deps, string(created.OrganizationID), provider, 1, 1)
	installed, err := credentials.ProviderCredentialsRotate(ctx, sso.ProviderCredentialsRotateRequest{CommandID: enterpriseCommand(t), ProviderID: provider, ExpectedVersion: 1,
		CredentialReference: initial, OverlapPolicy: sso.NewNoCredentialOverlapPolicy()})
	if err != nil || installed.Completion.Outcome != identity.CommitOutcomeCommitted || installed.Version != 2 || !installed.Active {
		t.Fatal("existing bearer owner did not install the original OAuth2 credential", err)
	}
	state := func() referenceSSOProviderCredentialsSnapshot {
		return referenceSSOProviderCredentialsState(t, ctx, f, string(created.OrganizationID), provider)
	}
	before := state()
	var originalConfiguration []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT configuration_envelope FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(created.OrganizationID), provider).Scan(&originalConfiguration); err != nil {
		t.Fatal(err)
	}
	replacement, body := referenceSSOProviderCredentialsOAuth2Reference(t, ctx, deps, string(created.OrganizationID), provider, 2, 2)
	post := func(target *http.Client, base, origin string, wire []byte) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/sso/provider/credentials-rotate", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", "reference-oauth2-provider-credentials-original")
		request.Header.Set("X-CSRF-Token", csrf)
		response, err := target.Do(request)
		if err != nil {
			t.Fatal("ordinary OAuth2 credential HTTPS request failed", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || response.TLS == nil || !response.TLS.HandshakeComplete || response.Header.Get("Set-Cookie") != "" || response.Header.Get("Authorization") != "" || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Location") != "" {
			t.Fatal("OAuth2 credential response lost bounded TLS custody or issued a browser credential")
		}
		if response.StatusCode != http.StatusNotFound && (response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store") {
			t.Fatal("OAuth2 credential response became cacheable or undocumented")
		}
		return response.StatusCode, data
	}
	if status, _ := post(originalClient, originalBase, origin, body); status != http.StatusNotFound || !reflect.DeepEqual(state(), before) {
		t.Fatal("unselected graph exposed OAuth2 credential rotation", status)
	}
	_, oidcBody, _ := referenceSSOProviderCredentialsReference(t, ctx, deps, string(created.OrganizationID), provider, 2, 2, time.Minute)
	if status, _ := post(client, api.URL, selectedOrigin, oidcBody); status != http.StatusForbidden || !reflect.DeepEqual(state(), before) {
		t.Fatal("fixed OAuth2 composer accepted an OIDC-authenticated reference", status)
	}
	status, first := post(client, api.URL, selectedOrigin, body)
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
	decoder := json.NewDecoder(bytes.NewReader(first))
	decoder.DisallowUnknownFields()
	if status != http.StatusOK || decoder.Decode(&reply) != nil || reply.ProviderID != provider || reply.Version != 3 || !reply.Active || reply.ReconciliationRequired || reply.Completion.CommandID == "" || reply.Completion.Outcome != "committed" {
		t.Fatal("selected OAuth2 browser did not return its exact safe committed successor", status)
	}
	after := state()
	if after.enabled || after.version != "3" || after.generation != "2" || after.credentialVersion != "3" || bytes.Equal(after.envelope, before.envelope) ||
		after.commands != before.commands+1 || after.keys != before.keys+1 || after.effects != before.effects+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("OAuth2 browser rotation did not retain exactly one disabled successor and native effect set")
	}
	wantEnvelope, err := replacement.EncryptedEnvelope().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	wantContext, err := json.Marshal(replacement.Context())
	if err != nil || !bytes.Equal(after.envelope, wantEnvelope) || !bytes.Equal(after.credentialContext, wantContext) {
		t.Fatal("OAuth2 browser rotation did not preserve the exact original encrypted reference", err)
	}
	var currentConfiguration []byte
	var protocol string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT protocol,configuration_envelope FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(created.OrganizationID), provider).Scan(&protocol, &currentConfiguration); err != nil || protocol != "oauth2" || !bytes.Equal(currentConfiguration, originalConfiguration) {
		t.Fatal("credential rotation changed static generic OAuth2 configuration", err)
	}
	if status, retry := post(client, api.URL, selectedOrigin, body); status != http.StatusOK || !bytes.Equal(retry, first) || !reflect.DeepEqual(state(), after) {
		t.Fatal("original OAuth2 ciphertext/key retry changed its durable result", status)
	}
	org := string(created.OrganizationID)
	proveReferenceCredentialsCutoverHTTPS(t, ctx, f, cutoverDomain, cookies, csrf, referenceCredentialsCutover{
		provider: provider, version: 3, generation: 2, state: state,
		ordinary: referenceCutoverGraph{client: client, base: api.URL, origin: selectedOrigin},
		cutover: startReferenceCredentialsCutoverGraph(t, ctx, config, deps, workers, selected, func(c reference.StoreConfiguration, _ identityhttp.Origin) (reference.StoreSet, error) {
			return reference.ComposeStoresWithOAuth2SSOProviderCredentials(c, deps)
		}),
		body: func(version, generation uint64) []byte {
			_, body := referenceSSOProviderCredentialsOAuth2Reference(t, ctx, deps, org, provider, version, generation)
			return body
		},
		enable: func(domain organization.DomainProof) {
			enabler, err := setup.WithProviderEnableAuthorization(referenceEnterpriseOIDCPolicy{allowOAuth2: true})
			if err != nil {
				t.Fatal(err)
			}
			// Protocol enablement also requires its configured disable owner.
			if enabler, err = enabler.WithProviderDisableAuthorization(referenceEnterpriseOIDCPolicy{allowOAuth2: true}); err != nil {
				t.Fatal(err)
			}
			checkpoint, err := enabler.ObserveOAuth2ProviderCredentialCheckpoint(ctx, provider, 3)
			if err != nil {
				t.Fatal("observe the browser-rotated OAuth2 credential", err)
			}
			enabled, err := enabler.ProviderEnable(ctx, sso.ProviderEnableRequest{ProviderID: provider, ExpectedVersion: 3, CredentialCheckpoint: checkpoint,
				DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(domain), ProofVersion: domain.ProofVersion}, IdempotencyKey: enterpriseKey(t, "oauth2-provider-credentials-enable")})
			if err != nil || enabled.Completion.Outcome != identity.CommitOutcomeCommitted || !enabled.Provider.Enabled {
				t.Fatal("native owner did not enable the rotated OAuth2 provider", err)
			}
		},
	})
	if providerConnections.Load() != 0 {
		t.Fatal("local OAuth2 credential registration or rotation contacted the configured provider")
	}
}

func referenceSSOProviderCredentialsOAuth2Reference(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies, org, provider string, version, generation uint64) (sso.EncryptedCredentialReference, []byte) {
	t.Helper()
	original, _, _ := referenceSSOProviderCredentialsReference(t, ctx, deps, org, provider, version, generation, time.Minute)
	binding := original.Context()
	binding.Protocol = "oauth2"
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 32)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: binding.EnvelopeKeyID, Context: aad})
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
	return qualified, body
}
