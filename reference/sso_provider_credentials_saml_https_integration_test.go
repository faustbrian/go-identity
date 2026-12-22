//go:build integration

package reference_test

import (
	"bytes"
	"context"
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

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/saml"
)

func TestReferencePostgresSSOProviderCredentialsSAMLHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderCredentialsSAMLHTTPS: true})
}

func proveReferenceSSOProviderCredentialsSAMLHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase, origin string, cookies []*http.Cookie, csrf string,
) {
	t.Helper()
	if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly || csrf == "" {
		t.Fatal("SAML signing rotation requires the genuine original browser cookie and synchronizer")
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
		t.Fatal("SAML signing browser session is not current", err)
	}
	actor, err := current.Session.Bindings()
	if err != nil || actor.Authentication.Proof.Method != "password" {
		t.Fatal("SAML signing browser lost original password provenance", err)
	}
	ownerFixture := referenceEnforcementAdminFixture{configuration: c, owner: actor.UserID}
	bearer := ownerFixture.enforcementProviderBearer(t, ctx, f, features)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
		IdempotencyKey: enterpriseKey(t, "saml-credentials-organization"), Name: "SAML credentials", Slug: "saml-credentials", CorrelationID: "saml-credentials"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID == "" {
		t.Fatal("genuine signed-in owner did not create its native organization", err)
	}
	current, err = sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || current.ValidateAt(time.Now()) != nil {
		t.Fatal("organization creation lost current browser authority", err)
	}
	actor, err = current.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := actor.Authority.Bindings()
	if err != nil || authority.Authorization.Version == 0 {
		t.Fatal("SAML signing owner has no observed authorization epoch", err)
	}
	policy := referenceSSOProviderCredentialsPolicy(t, actor.UserID, created.OrganizationID, authority.Authorization.Version, time.Now().Add(2*time.Minute))
	api := httptest.NewUnstartedServer(nil)
	t.Cleanup(api.Close)
	selectedOrigin := identityhttp.Origin("https://" + api.Listener.Addr().String())
	selected := c
	selected.HTTPOrganization, selected.HTTPDirectorySync = nil, nil
	selected.SSOProviderCredentials = &reference.SSOProviderCredentialsConfiguration{TenantID: otpTenant, OrganizationID: string(created.OrganizationID),
		PolicyID: "reference-provider-credentials-saml", KeyReference: "issue-envelope", IngressKeyID: "issue-envelope", MaximumReferenceLifetime: time.Minute, Authorization: policy}
	selected.HTTPSSOProviderCredentials = &reference.HTTPSSOProviderCredentialsConfiguration{Origins: []identityhttp.Origin{selectedOrigin},
		AdminNamespace: "ref-saml-credentials", AdminKey: [32]byte{0xe3}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("ordinary SAML signing rotation exhausted administrative admission")
			return ctx.Err()
		}}
	stores, err := reference.ComposeStoresWithSAMLSSOProviderCredentials(selected, deps, selectedOrigin)
	if err != nil {
		t.Fatal("compose selected original-browser SAML signing graph", err)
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
	apply.CommandID, apply.IdempotencyKey = enterpriseCommand(t), enterpriseKey(t, "saml-credentials-migrations")
	if result, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply original credential and SAML protocol histories", err)
	}
	cutoverDomain := prepareReferenceCutoverDomain(t, ctx, f, &ownerFixture, bearer, actor.UserID, created.OrganizationID, "saml-credentials.example.invalid")
	if err := selectedFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(config, deps, selectedFeatures)
	if err != nil {
		t.Fatal(err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("selected SAML signing graph is not ready", ready.Failures)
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
	setup, err := referenceSSOProviderNativeSetup(t, f, c, deps, bearer).WithSAMLRegistration(string(selectedOrigin), saml.ValidateRegistration)
	if err != nil {
		t.Fatal(err)
	}
	idpSigner := newReferenceSAMLIdPFixture(t, time.Now().UTC())
	configuration, err := sso.NewSAMLConfiguration(sso.SAMLConfigurationSpec{EntityID: idp.URL, RedirectEndpoint: idp.URL + "/login", SigningCertificates: [][]byte{idpSigner.certificateDER}})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "name_id"})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := setup.ProviderRegisterSaml(ctx, sso.ProviderRegisterSamlRequest{OrganizationID: string(created.OrganizationID), CommandID: enterpriseCommand(t),
		Configuration: configuration, Mapping: mapping, Domains: []string{"saml-credentials.example.invalid"}, IdempotencyKey: enterpriseKey(t, "saml-credentials-register")})
	if err != nil || registered.Completion.Outcome != identity.CommitOutcomeCommitted || registered.Provider.Protocol != "saml" || registered.Provider.Enabled || registered.Provider.Version != 1 || registered.Provider.ID == "" {
		t.Fatal("native owner did not register a genuine disabled SAML provider", err)
	}
	provider := registered.Provider.ID
	setup, err = setup.WithSAMLSigningCredentialValidator(saml.ValidateSPSigningCredential)
	if err != nil {
		t.Fatal(err)
	}
	setup, err = setup.ForOrganization(string(created.OrganizationID))
	if err != nil {
		t.Fatal(err)
	}
	referenceSSOProviderEnableSAMLInstall(t, ctx, setup, deps, created.OrganizationID, provider)
	state := func() referenceSSOProviderCredentialsSnapshot {
		return referenceSSOProviderCredentialsState(t, ctx, f, string(created.OrganizationID), provider)
	}
	before := state()
	if before.enabled || before.version != "2" || before.generation != "1" || before.credentialVersion != "2" {
		t.Fatal("SAML browser predecessor is not the installed disabled signing generation")
	}
	originalMetadata := referenceSSOProviderCredentialsSAMLMetadata(t, ctx, f, deps, string(created.OrganizationID), provider, 2)
	defer clear(originalMetadata)
	replacement, body, expires := referenceSSOProviderCredentialsSAMLReference(t, ctx, deps, string(created.OrganizationID), provider, 2, 2, 3*time.Second)
	post := func(target *http.Client, base, browserOrigin, key string) (int, []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/sso/provider/credentials-rotate", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.AddCookie(cookies[0])
		request.Header.Set("Origin", browserOrigin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
		request.Header.Set("X-CSRF-Token", csrf)
		response, err := target.Do(request)
		if err != nil {
			t.Fatal("ordinary SAML signing HTTPS request failed", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || response.TLS == nil || !response.TLS.HandshakeComplete ||
			len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("Authorization") != "" || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Location") != "" {
			t.Fatal("SAML signing response lost bounded TLS custody or issued a browser credential")
		}
		if response.StatusCode != http.StatusNotFound && (response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff") {
			t.Fatal("SAML signing response became cacheable or undocumented")
		}
		for _, secret := range []string{cookies[0].Value, csrf, key, "issue-envelope", idp.URL, base64.RawURLEncoding.EncodeToString(before.envelope)} {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("SAML signing response disclosed browser or private provider custody")
			}
		}
		return response.StatusCode, data
	}
	const key = "reference-saml-provider-credentials-original"
	if status, _ := post(originalClient, originalBase, origin, key); status != http.StatusNotFound || !reflect.DeepEqual(state(), before) {
		t.Fatal("unselected graph exposed SAML signing rotation", status)
	}
	proveReferenceSSOProviderCredentialsSAMLToolkit(t, ctx, f, client, api.URL, string(selectedOrigin), cookies[0], csrf, actor.UserID,
		actor.SessionID, string(created.OrganizationID), provider, key, replacement, before)
	status, first := post(client, api.URL, string(selectedOrigin), key)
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
	var fields map[string]json.RawMessage
	if status != http.StatusOK || decoder.Decode(&reply) != nil || json.Unmarshal(first, &fields) != nil || len(fields) != 5 ||
		reply.ProviderID != provider || reply.Version != 3 || !reply.Active || reply.ReconciliationRequired || reply.Completion.CommandID == "" || reply.Completion.Outcome != "committed" {
		t.Fatal("SAML browser did not return the exact redacted native signing successor", status)
	}
	after := state()
	if after.enabled || after.version != "3" || after.generation != "2" || after.credentialVersion != "3" || bytes.Equal(after.envelope, before.envelope) ||
		after.commands != before.commands+1 || after.keys != before.keys+1 || after.effects != before.effects+1 || after.audits != before.audits+1 || after.events != before.events+1 {
		t.Fatal("SAML browser rotation did not retain exactly one disabled signing successor and native effect set")
	}
	command, err := base64.RawURLEncoding.DecodeString(reply.Completion.CommandID)
	if err != nil {
		t.Fatal("SAML signing completion returned an invalid command identity")
	}
	var audits, events, effects int64
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.tenant_id=$2
  AND r.action='identity.sso.provider.credentials-rotate' AND r.outcome=1 AND r.actor_id=$3 AND r.subject_id=$4),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.command_id=$1 AND b.tenant_id=$2 AND m.topic='sso.provider_credentials_rotated.v1'),
 (SELECT count(*) FROM sso_providers.credential_effects WHERE command_id=$5 AND tenant_id=$2 AND organization_id=$6 AND provider_id=$4)`,
		command, otpTenant, string(actor.UserID), provider, reply.Completion.CommandID, string(created.OrganizationID)).Scan(&audits, &events, &effects)
	if err != nil || audits != 1 || events != 1 || effects != 1 {
		t.Fatal("SAML signing completion did not identify one exact actor-bound audit, rotation event and native effect", err)
	}
	wantEnvelope, err := replacement.EncryptedEnvelope().MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	wantContext, err := json.Marshal(replacement.Context())
	if err != nil || !bytes.Equal(after.envelope, wantEnvelope) || !bytes.Equal(after.credentialContext, wantContext) {
		t.Fatal("SAML browser rotation did not preserve the original encrypted signing reference", err)
	}
	currentMetadata := referenceSSOProviderCredentialsSAMLMetadata(t, ctx, f, deps, string(created.OrganizationID), provider, 3)
	defer clear(currentMetadata)
	if !bytes.Equal(currentMetadata, originalMetadata) {
		t.Fatal("SP signing rotation changed registered SP origin, IdP pins or SAML metadata")
	}
	if status, retry := post(client, api.URL, string(selectedOrigin), key); status != http.StatusOK || !bytes.Equal(retry, first) || !reflect.DeepEqual(state(), after) {
		t.Fatal("original SAML signing ciphertext/key retry changed its durable result", status)
	}
	timer := time.NewTimer(time.Until(expires.Add(20 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	if status, retry := post(client, api.URL, string(selectedOrigin), key); status != http.StatusOK || !bytes.Equal(retry, first) || !reflect.DeepEqual(state(), after) {
		t.Fatal("expired original SAML signing ciphertext lost exact keyed recovery", status)
	}
	org := string(created.OrganizationID)
	proveReferenceCredentialsCutoverHTTPS(t, ctx, f, cutoverDomain, cookies, csrf, referenceCredentialsCutover{
		provider: provider, version: 3, generation: 2, state: state,
		ordinary: referenceCutoverGraph{client: client, base: api.URL, origin: string(selectedOrigin)},
		cutover: startReferenceCredentialsCutoverGraph(t, ctx, config, deps, workers, selected, func(c reference.StoreConfiguration, _ identityhttp.Origin) (reference.StoreSet, error) {
			return reference.ComposeStoresWithSAMLSSOProviderCredentials(c, deps, selectedOrigin)
		}),
		body: func(version, generation uint64) []byte {
			_, body, _ := referenceSSOProviderCredentialsSAMLReference(t, ctx, deps, org, provider, version, generation, time.Minute)
			return body
		},
		enable: func(domain organization.DomainProof) {
			enabler, err := setup.WithProviderEnableAuthorization(referenceEnterpriseOIDCPolicy{allowSAML: true})
			if err != nil {
				t.Fatal(err)
			}
			// Protocol enablement also requires its configured disable owner.
			if enabler, err = enabler.WithProviderDisableAuthorization(referenceEnterpriseOIDCPolicy{allowSAML: true}); err != nil {
				t.Fatal(err)
			}
			checkpoint, err := enabler.ObserveSAMLProviderCredentialCheckpoint(ctx, provider, 3)
			if err != nil {
				t.Fatal("observe the browser-rotated SAML signer", err)
			}
			enabled, err := enabler.ProviderEnable(ctx, sso.ProviderEnableRequest{ProviderID: provider, ExpectedVersion: 3, CredentialCheckpoint: checkpoint,
				DomainProofCheckpoint: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(domain), ProofVersion: domain.ProofVersion}, IdempotencyKey: enterpriseKey(t, "saml-provider-credentials-enable")})
			if err != nil || enabled.Completion.Outcome != identity.CommitOutcomeCommitted || !enabled.Provider.Enabled {
				t.Fatal("native owner did not enable the rotated SAML provider", err)
			}
		},
	})
	if providerConnections.Load() != 0 {
		t.Fatal("local SAML registration or signing rotation contacted the configured provider")
	}
}

func referenceSSOProviderCredentialsSAMLReference(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies, org, provider string, version, generation uint64, lifetime time.Duration) (sso.EncryptedCredentialReference, []byte, time.Time) {
	t.Helper()
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	bundle := referenceSAMLSPCredential(t, ctx, now)
	defer clear(bundle)
	binding := sso.CredentialReferenceContext{TenantID: otpTenant, OrganizationID: org, ProviderID: provider, Protocol: "saml", Purpose: sso.SAMLSigningCredentialPurpose,
		Generation: generation, ProviderVersion: version, Audience: "identity.sso.provider.credentials-rotate", EnvelopeKeyID: "issue-envelope", IssuedAt: now, ExpiresAt: now.Add(lifetime)}
	aad, err := binding.EncryptionContext()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: bundle, KeyReference: binding.EnvelopeKeyID, Context: aad})
	clear(bundle)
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

func referenceSSOProviderCredentialsSAMLMetadata(t *testing.T, ctx context.Context, f liveStores, deps reference.ReferenceDependencies, org, provider string, version uint64) []byte {
	t.Helper()
	var wire []byte
	var protocol string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT protocol,COALESCE(metadata_configuration_envelope,configuration_envelope) FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, org, provider).Scan(&protocol, &wire); err != nil || protocol != "saml" {
		t.Fatal("read exact encrypted SAML configuration", err)
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": otpTenant, "organization": org, "provider": provider, "protocol": "saml", "purpose": "static-configuration", "version": strconv.FormatUint(version, 10)})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		t.Fatal("authenticate original SAML metadata and IdP pins at current version", err)
	}
	return plain
}
