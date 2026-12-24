//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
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
	"github.com/faustbrian/go-sso/saml"
)

func TestReferencePostgresSSOProviderRegisterOIDCHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderRegisterOIDCHTTPS: true})
}

func TestReferencePostgresSSOProviderRegisterOAuthHTTPS(t *testing.T) {
	for _, history := range []string{"fresh", "installed-oidc"} {
		t.Run(history, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderRegisterOAuthHTTPS: history})
		})
	}
}

func TestReferencePostgresSSOProviderRegisterSAMLHTTPS(t *testing.T) {
	for _, history := range []string{"fresh", "installed-oidc", "fresh-metadata"} {
		t.Run(history, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderRegisterSAMLHTTPS: history})
		})
	}
}

// Every observation delegates to the real ACL engine. Replacing the snapshot
// withdraws the trusted organization's grant without changing native epochs or
// manufacturing authorization evidence, including on historical recovery.
type referenceSSOProviderRegistrationAuthorization struct {
	current atomic.Pointer[referenceSSOProviderUpdateAuthorization]
}

func (p *referenceSSOProviderRegistrationAuthorization) ObserveProviderRegistrationAuthorization(ctx context.Context, dc authorization.DecisionContext, epoch uint64) (ssopg.ProviderRegistrationAuthorizationEvidence, error) {
	current := p.current.Load()
	if current == nil {
		return ssopg.ProviderRegistrationAuthorizationEvidence{}, sso.ErrUnavailable
	}
	return current.ObserveProviderUpdateAuthorization(ctx, dc, epoch)
}

// Only metadata resolution is controlled. Browser authority, native prepared
// custody, PostgreSQL effects and reconstruction use the actual owners below.
type referenceSSOProviderRegistrationMetadataFunc func(context.Context, string, url.URL) (sso.OIDCStaticMetadata, error)

func (resolve referenceSSOProviderRegistrationMetadataFunc) ResolveOIDCRegistrationMetadata(ctx context.Context, issuer string, source url.URL) (sso.OIDCStaticMetadata, error) {
	return resolve(ctx, issuer, source)
}

func proveReferenceSSOProviderRegistrationHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase, origin string, cookies []*http.Cookie, csrf, protocol, history string,
) {
	t.Helper()
	submitted := history == "fresh-metadata"
	if submitted && protocol != "saml" {
		t.Fatal("a submitted metadata document applies only to SAML registration")
	}
	if submitted {
		history = "fresh"
	}
	if protocol != "oidc" && protocol != "oauth2" && protocol != "saml" || history != "fresh" && history != "installed-oidc" || protocol == "oidc" && history != "fresh" {
		t.Fatal("registration witness requires an explicit supported protocol and install history")
	}
	if len(cookies) != 1 || cookies[0] == nil || !cookies[0].HttpOnly || csrf == "" {
		t.Fatal("registration requires the genuine original browser cookie and synchronizer")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("parse original registration browser token")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	read, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || read.ValidateAt(time.Now()) != nil {
		t.Fatal("original registration browser session is not current", err)
	}
	actor, err := read.Session.Bindings()
	if err != nil || actor.Authentication.Proof.Method != "password" {
		t.Fatal("registration browser lost ordinary password provenance", err)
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
	trusted := createOrganization("provider-register-trusted")
	foreign := createOrganization("provider-register-foreign")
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
		t.Fatal("registration owner has no independently observed native authorization epoch", err)
	}
	var now time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	trustedPolicy := referenceSSOProviderUpdatePolicy(t, actor.UserID, trusted, authority.Authorization.Version, now.Add(2*time.Minute))
	withdrawnPolicy := referenceSSOProviderUpdatePolicy(t, actor.UserID, foreign, authority.Authorization.Version, now.Add(2*time.Minute))
	policy := &referenceSSOProviderRegistrationAuthorization{}
	policy.current.Store(&trustedPolicy)
	var discoveryConfiguration *reference.SSOProviderRegisterOIDCDiscoveryConfiguration
	var discoveryPrivate []string
	const trustedSAMLOrigin = "https://reference-register-sp.example.invalid"
	type graph struct {
		client       *http.Client
		base, origin string
		close        func()
	}
	// Only the selected OIDC graph composes provider lifecycle hooks.
	lifecycle := &referenceProviderLifecycleHook{}
	lifecycleHooks := referenceProviderLifecycleHooks(t, lifecycle)
	compose := func(selectedProtocol string, tenant identity.TenantID, org organization.ID, browser, migrate bool, suffix string) graph {
		t.Helper()
		api := httptest.NewUnstartedServer(nil)
		t.Cleanup(api.Close)
		selectedOrigin := "https://" + api.Listener.Addr().String()
		selected := c
		selected.HTTPOrganization, selected.HTTPDirectorySync = nil, nil
		selected.SSOProviderRegisterOIDC, selected.HTTPSSOProviderRegisterOIDC = nil, nil
		selected.SSOProviderRegisterOAuth, selected.HTTPSSOProviderRegisterOAuth = nil, nil
		selected.SSOProviderRegisterSAML, selected.HTTPSSOProviderRegisterSAML = nil, nil
		denied := func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("healthy registration journey unexpectedly exhausted administrative admission")
			return ctx.Err()
		}
		switch selectedProtocol {
		case "oidc":
			selected.SSOProviderRegisterOIDC = &reference.SSOProviderRegisterOIDCConfiguration{TenantID: tenant, OrganizationID: string(org),
				PolicyID: "reference-provider-register", KeyReference: "issue-envelope", Authorization: policy, Discovery: discoveryConfiguration}
			if suffix == "selected" {
				selected.SSOProviderRegisterOIDC.Hooks = lifecycleHooks
			}
			if browser {
				selected.HTTPSSOProviderRegisterOIDC = &reference.HTTPSSOProviderRegisterOIDCConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(selectedOrigin)},
					AdminNamespace: "ref-register-" + suffix, AdminKey: [32]byte{0xbd}, Denied: denied}
			}
		case "oauth2":
			selected.SSOProviderRegisterOAuth = &reference.SSOProviderRegisterOAuthConfiguration{TenantID: tenant, OrganizationID: string(org),
				PolicyID: "reference-provider-register", KeyReference: "issue-envelope", Authorization: policy}
			if suffix == "selected" {
				selected.SSOProviderRegisterOAuth.Hooks = lifecycleHooks
			}
			if browser {
				selected.HTTPSSOProviderRegisterOAuth = &reference.HTTPSSOProviderRegisterOAuthConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(selectedOrigin)},
					AdminNamespace: "ref-register-" + suffix, AdminKey: [32]byte{0xbd}, Denied: denied}
			}
		case "saml":
			selected.SSOProviderRegisterSAML = &reference.SSOProviderRegisterSAMLConfiguration{TenantID: tenant, OrganizationID: string(org),
				PolicyID: "reference-provider-register", KeyReference: "issue-envelope", Authorization: policy, TrustedOrigin: identityhttp.Origin(trustedSAMLOrigin)}
			if suffix == "selected" {
				selected.SSOProviderRegisterSAML.Hooks = lifecycleHooks
			}
			if browser {
				selected.HTTPSSOProviderRegisterSAML = &reference.HTTPSSOProviderRegisterSAMLConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(selectedOrigin)},
					AdminNamespace: "ref-register-" + suffix, AdminKey: [32]byte{0xbd}, Denied: denied}
			}
		default:
			t.Fatal("registration fixture selected an unsupported protocol")
		}
		stores, selectedFeatures := composeReferenceAPIKeyGraph(t, selected, deps, workers)
		if migrate {
			apply := applyRequest(t, ctx, stores, []reference.ModuleID{"organization/postgres", "sso/postgres"})
			apply.CommandID = enterpriseCommand(t)
			apply.IdempotencyKey = enterpriseKey(t, "provider-register-"+selectedProtocol+"-migrations")
			if result, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
				t.Fatal("apply actual selected registration migrations", err)
			}
		}
		if err := selectedFeatures.Initialize(ctx); err != nil {
			t.Fatal("initialize actual provider-registration graph", err)
		}
		server, err := reference.NewServer(config, deps, selectedFeatures)
		if err != nil {
			t.Fatal("compose actual browser registration server", err)
		}
		if ready := server.Readiness(ctx); !ready.Ready {
			t.Fatal("provider-registration graph is not ready", ready.Failures)
		}
		api.Config.Handler = server.Handler()
		api.StartTLS()
		client := api.Client()
		client.Timeout = 5 * time.Second
		client.Jar = nil
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return graph{client, api.URL, selectedOrigin, api.Close}
	}
	if history == "installed-oidc" {
		installed := compose("oidc", otpTenant, trusted, true, true, "installed-oidc")
		installed.close()
	}
	nativeOnly := compose(protocol, otpTenant, trusted, false, true, "native")
	operation, path, key := "identity.sso.provider.register-oidc", "/v1/sso/provider/register-oidc", "reference-register-oidc-original"
	oppositeProtocol, oppositePath := "oauth2", "/v1/sso/provider/register-oauth"
	if protocol == "oauth2" {
		operation, path, key = "identity.sso.provider.register-oauth", "/v1/sso/provider/register-oauth", "reference-register-oauth-original"
		oppositeProtocol, oppositePath = "oidc", "/v1/sso/provider/register-oidc"
	}
	if protocol == "saml" {
		operation, path, key = "identity.sso.provider.register-saml", "/v1/sso/provider/register-saml", "reference-register-saml-original"
		oppositeProtocol, oppositePath = "oidc", "/v1/sso/provider/register-oidc"
	}
	type effects struct{ providers, commands, mappings, effects, audits, events int64 }
	state := func() effects {
		t.Helper()
		var found effects
		err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM sso_providers.providers WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$3),
 (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND actor_id=$2 AND route_id=$3),
 (SELECT count(*) FROM sso_providers.command_effects WHERE tenant_id=$1),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action=$3 AND outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.purpose=$3)`, otpTenant, string(actor.UserID), operation).Scan(
			&found.providers, &found.commands, &found.mappings, &found.effects, &found.audits, &found.events)
		if err != nil {
			t.Fatal("read narrow provider registration and atomic effect counts", err)
		}
		return found
	}
	before := state()
	const issuer = "https://reference-register-idp.example.invalid/tenant"
	domains := []string{"first.register.example.invalid", "second.register.example.invalid"}
	metadata := sso.OIDCStaticMetadataSpec{Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys"}
	mapping := sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub", EmailClaim: "email", VerifiedEmailClaim: "email_verified", DisplayNameClaim: "name"}
	intent := map[string]any{"issuer": issuer, "staticMetadata": map[string]any{"issuer": metadata.Issuer, "authorizationEndpoint": metadata.AuthorizationEndpoint,
		"tokenEndpoint": metadata.TokenEndpoint, "jwksURI": metadata.JWKSURI}, "domains": domains,
		"mapping": map[string]any{"version": mapping.Version, "subjectClaim": mapping.SubjectClaim, "emailClaim": mapping.EmailClaim,
			"verifiedEmailClaim": mapping.VerifiedEmailClaim, "displayNameClaim": mapping.DisplayNameClaim}}
	proof := sso.IdentityProofPolicySpec{Version: 4, Issuer: issuer, SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailBooleanClaim}
	if protocol == "oauth2" {
		intent = map[string]any{"authorizationEndpoint": issuer + "/authorize", "tokenEndpoint": issuer + "/token", "identityEndpoint": issuer + "/identity", "revocationEndpoint": issuer + "/revoke",
			"identityProofPolicy": map[string]any{"version": proof.Version, "issuer": proof.Issuer, "subjectKind": "string", "emailVerification": "boolean-claim"},
			"domains":             domains, "mapping": intent["mapping"]}
	}
	var samlConfiguration sso.SAMLConfigurationSpec
	if protocol == "saml" {
		idp := newReferenceSAMLIdPFixture(t, now)
		samlConfiguration = sso.SAMLConfigurationSpec{EntityID: issuer, RedirectEndpoint: issuer + "/saml/redirect", SigningCertificates: [][]byte{idp.certificateDER}}
		mapping.SubjectClaim = "name_id"
		intent = map[string]any{"configuration": map[string]any{"entityID": samlConfiguration.EntityID, "redirectEndpoint": samlConfiguration.RedirectEndpoint,
			"signingCertificates": []string{base64.StdEncoding.EncodeToString(idp.certificateDER)}}, "domains": domains,
			"mapping": map[string]any{"version": mapping.Version, "subjectClaim": mapping.SubjectClaim, "emailClaim": mapping.EmailClaim,
				"verifiedEmailClaim": mapping.VerifiedEmailClaim, "displayNameClaim": mapping.DisplayNameClaim}}
		discoveryPrivate = []string{base64.StdEncoding.EncodeToString(idp.certificateDER)}
	}
	// The submitted-document variant registers the same IdP fields from one
	// metadata document instead of explicit configuration.
	samlDocument := func(redirect string) string {
		return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="` + samlConfiguration.EntityID + `">` +
			`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` +
			base64.StdEncoding.EncodeToString(samlConfiguration.SigningCertificates[0]) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
			`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="` + redirect + `"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	}
	var metadataPin string
	if submitted {
		document := samlDocument(samlConfiguration.RedirectEndpoint)
		digest := sha256.Sum256([]byte(document))
		metadataPin = hex.EncodeToString(digest[:])
		delete(intent, "configuration")
		intent["idpMetadata"] = document
	}
	type response struct {
		status int
		body   []byte
	}
	post := func(target graph, path string, body any, key, synchronizer string) response {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.base+path, bytes.NewReader(wire))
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
			t.Fatal("real provider-registration HTTPS request failed", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(result.Body, 4097))
		closeErr := result.Body.Close()
		if readErr != nil || closeErr != nil || len(data) > 4096 || result.TLS == nil || !result.TLS.HandshakeComplete ||
			len(result.Header.Values("Set-Cookie")) != 0 || result.Header.Get("X-CSRF-Token") != "" || result.Header.Get("Authorization") != "" || result.Header.Get("Location") != "" {
			t.Fatal("registration lost bounded TLS response or issued browser/login authority")
		}
		for _, secret := range append([]string{cookies[0].Value, csrf, key, synchronizer, issuer, domains[0], domains[1], "issue-envelope", "checkpoint", "recoveryGrant"}, discoveryPrivate...) {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Fatal("registration disclosed custody, static configuration or recovery material")
			}
		}
		if result.StatusCode != http.StatusNotFound {
			if result.Header.Get("Content-Type") != "application/json" || result.Header.Get("Cache-Control") != "no-store" || result.Header.Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("registration returned cacheable or undocumented response metadata")
			}
			if result.StatusCode != http.StatusOK {
				var fields map[string]json.RawMessage
				var code string
				if json.Unmarshal(data, &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["error"], &code) != nil || code == "" {
					t.Fatal("registration denial disclosed success or checkpoint output")
				}
			}
		}
		return response{result.StatusCode, data}
	}
	for _, target := range []graph{{client: originalClient, base: originalBase, origin: origin}, nativeOnly} {
		if out := post(target, path, intent, key, csrf); out.status != http.StatusNotFound || state() != before {
			t.Fatal("default-off or native-only graph exposed browser registration", out.status)
		}
	}
	selected := compose(protocol, otpTenant, trusted, true, false, "selected")
	if out := post(selected, oppositePath, intent, key, csrf); out.status != http.StatusNotFound || state() != before {
		t.Fatal("one registration profile silently selected the other protocol", out.status)
	}
	if protocol == "oauth2" || protocol == "saml" {
		oidcOnly := compose(oppositeProtocol, otpTenant, trusted, true, false, "oidc-only")
		if out := post(oidcOnly, path, intent, key, csrf); out.status != http.StatusNotFound || state() != before {
			t.Fatal("OIDC-only registration graph silently selected another protocol", out.status)
		}
		oidcOnly.close()
	}
	foreignOrganization := compose(protocol, otpTenant, foreign, true, false, "foreign-org")
	foreignTenant := compose(protocol, "register-other-tenant", trusted, true, false, "foreign-tenant")
	for _, denial := range []struct {
		name   string
		target graph
		csrf   string
	}{
		{"missing-synchronizer", selected, ""}, {"foreign-organization", foreignOrganization, csrf}, {"foreign-tenant", foreignTenant, csrf},
	} {
		if out := post(denial.target, path, intent, "registration-denied-"+denial.name, denial.csrf); out.status != http.StatusForbidden || state() != before {
			t.Fatal(denial.name, "obtained registration authority or durable effects", out.status)
		}
	}
	if protocol == "saml" {
		if out := post(selected, path, intent, "registration-denied-wrong-synchronizer", csrf+"-wrong"); out.status != http.StatusForbidden || state() != before {
			t.Fatal("wrong synchronizer obtained SAML registration authority or durable effects", out.status)
		}
	}
	if out := post(selected, "/v1/sso/signin-start", intent, key, csrf); out.status != http.StatusNotFound || state() != before {
		t.Fatal("static registration selection exposed a login operation", out.status)
	}
	first := post(selected, path, intent, key, csrf)
	type registrationReply struct {
		ProviderID                   string `json:"providerID"`
		Version                      uint64 `json:"version"`
		Enabled                      bool   `json:"enabled"`
		MappingVersion               uint64 `json:"mappingVersion"`
		VerificationRequirementCount uint32 `json:"verificationRequirementCount"`
		SPMetadata                   *struct {
			EntityID             string `json:"entityID"`
			AssertionConsumerURL string `json:"assertionConsumerURL"`
		} `json:"spMetadata,omitempty"`
		Completion struct {
			CommandID string `json:"commandID"`
			Outcome   string `json:"outcome"`
		} `json:"completion"`
	}
	var reply registrationReply
	var projection map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(first.body))
	decoder.DisallowUnknownFields()
	projectionFields := 6
	if protocol == "saml" {
		projectionFields++
	}
	if first.status != http.StatusOK || decoder.Decode(&reply) != nil || json.Unmarshal(first.body, &projection) != nil || len(projection) != projectionFields ||
		reply.ProviderID == "" || reply.Version != 1 || reply.Enabled || reply.MappingVersion != 1 || reply.VerificationRequirementCount != 2 ||
		reply.Completion.CommandID == "" || reply.Completion.Outcome != "committed" {
		t.Fatal("registration did not return exact safe disabled v1, pending requirements and committed receipt", first.status)
	}
	hookOperation := map[string]string{"oidc": "identity.sso.provider.register-oidc", "oauth2": "identity.sso.provider.register-oauth", "saml": "identity.sso.provider.register-saml"}[protocol]
	if hookOperation == "" || len(lifecycle.before) != 1 || len(lifecycle.before[0].Fields) != 0 ||
		lifecycle.before[0].Context.OperationID != hookOperation || string(lifecycle.before[0].Context.CommandID) != reply.Completion.CommandID ||
		len(lifecycle.after) != 1 || lifecycle.after[0].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted {
		t.Fatal("the composed registration did not run the kernel hook profile once and observe its commit", protocol)
	}
	for _, field := range []string{"providerID", "version", "enabled", "mappingVersion", "verificationRequirementCount", "completion"} {
		if projection[field] == nil {
			t.Fatal("registration omitted its documented safe result")
		}
	}
	if protocol == "saml" {
		if projection["spMetadata"] == nil || reply.SPMetadata == nil ||
			reply.SPMetadata.EntityID != trustedSAMLOrigin+"/saml2/"+reply.ProviderID+"/metadata" ||
			reply.SPMetadata.AssertionConsumerURL != trustedSAMLOrigin+"/saml2/"+reply.ProviderID+"/acs" {
			t.Fatal("SAML registration did not return exact deployment-owned SP metadata")
		}
		for _, samlPath := range []string{"/v1/sso/saml-start", "/saml2/" + reply.ProviderID + "/acs"} {
			if out := post(selected, samlPath, intent, key, csrf); out.status != http.StatusNotFound {
				t.Fatal("static SAML registration exposed a protocol login route", out.status)
			}
		}
	} else if reply.SPMetadata != nil {
		t.Fatal("non-SAML registration returned SP metadata")
	}
	after := state()
	if after != (effects{before.providers + 1, before.commands + 1, before.mappings + 1, before.effects + 1, before.audits + 1, before.events + 1}) {
		t.Fatal("registration did not commit exactly one provider, command, key, audit and event")
	}
	command, err := base64.RawURLEncoding.DecodeString(reply.Completion.CommandID)
	if err != nil {
		t.Fatal("registration returned an invalid command identity")
	}
	var audits, events, nativeEffects int64
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.tenant_id=$2 AND r.action=$7 AND r.outcome=1 AND r.actor_id=$3 AND r.subject_id=$4),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.command_id=$1 AND b.tenant_id=$2 AND m.topic='sso.provider_registered.v1'),
 (SELECT count(*) FROM sso_providers.command_effects WHERE command_id=$5 AND tenant_id=$2 AND organization_id=$6 AND provider_id=$4)`,
		command, otpTenant, string(actor.UserID), reply.ProviderID, reply.Completion.CommandID, string(trusted), operation).Scan(&audits, &events, &nativeEffects)
	if err != nil || audits != 1 || events != 1 || nativeEffects != 1 {
		t.Fatal("registration receipt did not identify one exact actor-bound audit, lifecycle event and native effect", err)
	}
	selected.close()
	reconstructed := compose(protocol, otpTenant, trusted, true, false, "reconstructed")
	if retry := post(reconstructed, path, intent, key, csrf); retry.status != http.StatusOK || !bytes.Equal(retry.body, first.body) || state() != after {
		t.Fatal("fresh HTTP graph lost the original registration receipt or duplicated durable effects", retry.status)
	}
	changed := make(map[string]any, len(intent))
	for name, value := range intent {
		changed[name] = value
	}
	changed["domains"] = []string{"different.register.example.invalid"}
	if out := post(reconstructed, path, changed, key, csrf); out.status != http.StatusConflict || state() != after {
		t.Fatal("changed static intent reused original keyed registration", out.status)
	}
	if protocol == "oauth2" {
		for _, field := range []string{"authorizationEndpoint", "tokenEndpoint", "identityEndpoint", "revocationEndpoint", "identityProofPolicy"} {
			changed := make(map[string]any, len(intent))
			for name, value := range intent {
				changed[name] = value
			}
			changed[field] = issuer + "/changed-" + field
			if field == "identityProofPolicy" {
				changed[field] = map[string]any{"version": proof.Version + 1, "issuer": proof.Issuer, "subjectKind": "string", "emailVerification": "boolean-claim"}
			}
			if out := post(reconstructed, path, changed, key, csrf); out.status != http.StatusConflict || state() != after {
				t.Fatal("changed original OAuth profile reused its keyed registration", field, out.status)
			}
		}
	}
	if protocol == "saml" {
		changed["domains"] = domains
		if submitted {
			changed["idpMetadata"] = samlDocument(samlConfiguration.RedirectEndpoint + "/changed")
		} else {
			changed["configuration"] = map[string]any{"entityID": samlConfiguration.EntityID, "redirectEndpoint": samlConfiguration.RedirectEndpoint + "/changed",
				"signingCertificates": intent["configuration"].(map[string]any)["signingCertificates"]}
		}
		if out := post(reconstructed, path, changed, key, csrf); out.status != http.StatusConflict || state() != after {
			t.Fatal("changed SAML configuration reused original keyed registration", out.status)
		}
	}
	policy.current.Store(&withdrawnPolicy)
	for _, deniedKey := range []string{key, "registration-after-withdrawal"} {
		if out := post(reconstructed, path, intent, deniedKey, csrf); out.status != http.StatusForbidden || state() != after {
			t.Fatal("withdrawn current ACL grant disclosed historical success or committed new registration", out.status)
		}
	}
	reader := referenceSSOProviderNativeSetup(t, f, c, deps, bearer)
	if protocol == "oauth2" {
		reader, err = reader.WithOAuthRegistration()
		if err != nil {
			t.Fatal("select the independent native OAuth2 reader", err)
		}
	}
	if protocol == "saml" {
		reader, err = reader.WithSAMLRegistration(trustedSAMLOrigin, saml.ValidateRegistration)
		if err != nil {
			t.Fatal("select the independent native SAML reader", err)
		}
	}
	observed, err := reader.ProviderGet(ctx, sso.ProviderGetRequest{OrganizationID: string(trusted), ProviderID: sso.ProviderID(reply.ProviderID)})
	if err != nil || observed.Provider.ID != reply.ProviderID || observed.Provider.OrganizationID != string(trusted) || observed.Provider.Protocol != protocol ||
		observed.Provider.Enabled || observed.Provider.Version != 1 || observed.Provider.MappingVersion != 1 || len(observed.Provider.VerifiedDomains) != 0 {
		t.Fatal("independent native reader did not retain the selected disabled v1 without verified-domain authority", err)
	}
	var enabled bool
	var version, mappingVersion string
	var pending int
	var sealed []byte
	err = f.pool.Raw().QueryRow(ctx, `SELECT enabled,metadata_version::text,mapping_version::text,pending_domains,configuration_envelope
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(trusted), reply.ProviderID).Scan(&enabled, &version, &mappingVersion, &pending, &sealed)
	if err != nil || enabled || version != "1" || mappingVersion != "1" || pending != len(domains) || len(sealed) == 0 {
		t.Fatal("persisted provider is not the exact disabled v1 with pending domain requirements", err)
	}
	defer clear(sealed)
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": otpTenant, "organization": string(trusted), "provider": reply.ProviderID,
		"protocol": protocol, "purpose": "static-configuration", "version": "1"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := envelope.ParseEnvelope(sealed)
	if err != nil {
		t.Fatal("parse native encrypted static registration configuration", err)
	}
	plain, err := crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: parsed, Context: binding})
	if err != nil {
		t.Fatal("read native encrypted static registration configuration", err)
	}
	defer clear(plain)
	if protocol == "saml" {
		var retained struct {
			IdP            sso.SAMLConfigurationSpec
			Origin         string
			Mapping        sso.AttributeMappingSpec
			Domains        []string
			MetadataSHA256 string
		}
		if json.Unmarshal(plain, &retained) != nil || !reflect.DeepEqual(retained.IdP, samlConfiguration) || retained.Origin != trustedSAMLOrigin || retained.MetadataSHA256 != metadataPin ||
			retained.Mapping != mapping || !reflect.DeepEqual(retained.Domains, domains) || state() != after {
			t.Fatal("native encrypted SAML configuration, stable SP origin, mapping or pending domains differ from original input")
		}
		var credentials, credentialEffects int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM sso_providers.credentials WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3),
 (SELECT count(*) FROM sso_providers.credential_effects WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3)`, otpTenant, string(trusted), reply.ProviderID).Scan(&credentials, &credentialEffects); err != nil || credentials != 0 || credentialEffects != 0 {
			t.Fatal("disabled static SAML registration installed SP signing custody or credential effects", err)
		}
		return
	}
	if protocol == "oauth2" {
		var retained struct {
			AuthorizationEndpoint, TokenEndpoint, IdentityEndpoint, RevocationEndpoint string
			Proof                                                                      sso.IdentityProofPolicySpec
			Mapping                                                                    sso.AttributeMappingSpec
			Domains                                                                    []string
		}
		if json.Unmarshal(plain, &retained) != nil || retained.AuthorizationEndpoint != issuer+"/authorize" || retained.TokenEndpoint != issuer+"/token" || retained.IdentityEndpoint != issuer+"/identity" || retained.RevocationEndpoint != issuer+"/revoke" || retained.Proof != proof || retained.Mapping != mapping || !reflect.DeepEqual(retained.Domains, domains) || state() != after {
			t.Fatal("native encrypted OAuth endpoints, proof policy, mapping or pending domains differ from original input")
		}
		return
	}
	var retained struct {
		Metadata sso.OIDCStaticMetadataSpec
		Mapping  sso.AttributeMappingSpec
		Domains  []string
	}
	if json.Unmarshal(plain, &retained) != nil || retained.Metadata != metadata || retained.Mapping != mapping || !reflect.DeepEqual(retained.Domains, domains) || state() != after {
		t.Fatal("native encrypted metadata or pending domains differ from the original static input")
	}

	// Discovery is a separate explicit selection, not an implicit change to the
	// completed static graph above. Successful variants use different keys and
	// issuers; native uniqueness and original-key custody remain authoritative.
	const discoveredIssuer = "https://reference-discovered-idp.example.invalid/tenant"
	source := url.URL{Scheme: "https", Host: "reference-approved-metadata.example.invalid", Path: "/selected.json", RawQuery: "revision=original"}
	discoveredMetadata := sso.OIDCStaticMetadataSpec{Issuer: discoveredIssuer, AuthorizationEndpoint: discoveredIssuer + "/authorize", TokenEndpoint: discoveredIssuer + "/token", JWKSURI: discoveredIssuer + "/keys"}
	resolved, err := sso.NewOIDCStaticMetadata(discoveredMetadata)
	if err != nil {
		t.Fatal(err)
	}
	var resolveCalls atomic.Int32
	resolver := referenceSSOProviderRegistrationMetadataFunc(func(call context.Context, selectedIssuer string, selectedSource url.URL) (sso.OIDCStaticMetadata, error) {
		resolveCalls.Add(1)
		if selectedIssuer != discoveredIssuer || selectedSource.String() != source.String() {
			t.Error("Reference reselected the deployment-approved issuer/source tuple")
			return sso.OIDCStaticMetadata{}, sso.ErrUnavailable
		}
		if _, ok := call.Deadline(); !ok {
			t.Error("Reference resolver call has no native bounded deadline")
			return sso.OIDCStaticMetadata{}, sso.ErrUnavailable
		}
		return resolved, call.Err()
	})
	discoveryConfiguration = &reference.SSOProviderRegisterOIDCDiscoveryConfiguration{Issuer: discoveredIssuer, DiscoveryURL: source, Resolver: resolver}
	discoveryPrivate = []string{discoveredIssuer, source.String()}
	discoveredIntent := map[string]any{"mode": "discovery", "domains": domains, "mapping": intent["mapping"]}
	const discoveredKey = "reference-register-oidc-discovered-original"
	discoveryBefore := state()
	if out := post(reconstructed, path, discoveredIntent, discoveredKey, csrf); out.status != http.StatusBadRequest || state() != discoveryBefore || resolveCalls.Load() != 0 {
		t.Fatal("unchanged static Reference graph accepted discovery or resolved metadata", out.status)
	}
	policy.current.Store(&trustedPolicy)
	discovered := compose("oidc", otpTenant, trusted, true, false, "discovered")
	discoveredForeign := compose("oidc", otpTenant, foreign, true, false, "discovered-foreign-org")
	discoveredForeignTenant := compose("oidc", "register-other-tenant", trusted, true, false, "discovered-foreign-tenant")
	for _, denial := range []struct {
		name   string
		target graph
		csrf   string
	}{
		{"missing-synchronizer", discovered, ""}, {"foreign-organization", discoveredForeign, csrf}, {"foreign-tenant", discoveredForeignTenant, csrf},
	} {
		if out := post(denial.target, path, discoveredIntent, "discovery-denied-"+denial.name, denial.csrf); out.status != http.StatusForbidden || state() != discoveryBefore || resolveCalls.Load() != 0 {
			t.Fatal("discovered registration without original current custody reached metadata or effects", denial.name, out.status)
		}
	}
	policy.current.Store(&withdrawnPolicy)
	if out := post(discovered, path, discoveredIntent, "discovery-denied-current-policy", csrf); out.status != http.StatusForbidden || state() != discoveryBefore || resolveCalls.Load() != 0 {
		t.Fatal("withdrawn current ACL grant reached discovery preparation", out.status)
	}
	policy.current.Store(&trustedPolicy)
	discoveredFirst := post(discovered, path, discoveredIntent, discoveredKey, csrf)
	var discoveredReply registrationReply
	discoveredProjection := make(map[string]json.RawMessage)
	discoveredDecoder := json.NewDecoder(bytes.NewReader(discoveredFirst.body))
	discoveredDecoder.DisallowUnknownFields()
	if discoveredFirst.status != http.StatusOK || discoveredDecoder.Decode(&discoveredReply) != nil || json.Unmarshal(discoveredFirst.body, &discoveredProjection) != nil || len(discoveredProjection) != 6 ||
		discoveredReply.ProviderID == "" || discoveredReply.ProviderID == reply.ProviderID || discoveredReply.Version != 1 || discoveredReply.Enabled || discoveredReply.MappingVersion != 1 || discoveredReply.VerificationRequirementCount != 2 ||
		discoveredReply.Completion.CommandID == "" || discoveredReply.Completion.CommandID == reply.Completion.CommandID || discoveredReply.Completion.Outcome != "committed" || resolveCalls.Load() != 1 {
		t.Fatal("discovered Reference registration did not commit one distinct safe disabled v1", discoveredFirst.status)
	}
	discoveryAfter := state()
	if discoveryAfter != (effects{discoveryBefore.providers + 1, discoveryBefore.commands + 1, discoveryBefore.mappings + 1, discoveryBefore.effects + 1, discoveryBefore.audits + 1, discoveryBefore.events + 1}) {
		t.Fatal("discovered Reference registration did not retain exactly one genuine native effect set")
	}
	var discoveredNativeEffects int64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM sso_providers.command_effects WHERE command_id=$1 AND tenant_id=$2 AND organization_id=$3 AND provider_id=$4`, discoveredReply.Completion.CommandID, otpTenant, string(trusted), discoveredReply.ProviderID).Scan(&discoveredNativeEffects); err != nil || discoveredNativeEffects != 1 {
		t.Fatal("discovered receipt did not identify its original trusted native provider effect", err)
	}
	discovered.close()
	changedRemote := discoveredMetadata
	changedRemote.AuthorizationEndpoint += "?revision=changed"
	resolved, err = sso.NewOIDCStaticMetadata(changedRemote)
	if err != nil {
		t.Fatal(err)
	}
	discoveredReconstructed := compose("oidc", otpTenant, trusted, true, false, "discovered-reconstructed")
	if retry := post(discoveredReconstructed, path, discoveredIntent, discoveredKey, csrf); retry.status != http.StatusOK || !bytes.Equal(retry.body, discoveredFirst.body) || state() != discoveryAfter || resolveCalls.Load() != 1 {
		t.Fatal("Reference reconstruction refetched metadata or lost original discovered custody/effects", retry.status)
	}
	if out := post(discoveredReconstructed, path, discoveredIntent, key, csrf); out.status != http.StatusConflict || state() != discoveryAfter || resolveCalls.Load() != 1 {
		t.Fatal("discovery reused an original static registration key", out.status)
	}
	if out := post(discoveredReconstructed, path, intent, discoveredKey, csrf); out.status != http.StatusConflict || state() != discoveryAfter || resolveCalls.Load() != 1 {
		t.Fatal("static registration reused original discovered custody", out.status)
	}
	policy.current.Store(&withdrawnPolicy)
	for _, deniedKey := range []string{discoveredKey, "discovered-registration-after-withdrawal"} {
		if out := post(discoveredReconstructed, path, discoveredIntent, deniedKey, csrf); out.status != http.StatusForbidden || state() != discoveryAfter || resolveCalls.Load() != 1 {
			t.Fatal("withdrawn current authority disclosed or re-prepared discovered registration", out.status)
		}
	}
	var discoveredEnabled bool
	var discoveredVersion, discoveredMappingVersion string
	var discoveredPending int
	var discoveredSealed []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT enabled,metadata_version::text,mapping_version::text,pending_domains,configuration_envelope
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, otpTenant, string(trusted), discoveredReply.ProviderID).Scan(&discoveredEnabled, &discoveredVersion, &discoveredMappingVersion, &discoveredPending, &discoveredSealed); err != nil || discoveredEnabled || discoveredVersion != "1" || discoveredMappingVersion != "1" || discoveredPending != len(domains) || len(discoveredSealed) == 0 {
		t.Fatal("persisted discovered provider gained activation or lost original v1 requirements", err)
	}
	defer clear(discoveredSealed)
	discoveredBinding, err := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": otpTenant, "organization": string(trusted), "provider": discoveredReply.ProviderID,
		"protocol": "oidc", "purpose": "static-configuration", "version": "1"})
	if err != nil {
		t.Fatal(err)
	}
	discoveredEnvelope, err := envelope.ParseEnvelope(discoveredSealed)
	if err != nil {
		t.Fatal(err)
	}
	discoveredPlain, err := crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: discoveredEnvelope, Context: discoveredBinding})
	if err != nil {
		t.Fatal("read genuine encrypted discovered registration configuration", err)
	}
	defer clear(discoveredPlain)
	if json.Unmarshal(discoveredPlain, &retained) != nil || retained.Metadata != discoveredMetadata || retained.Mapping != mapping || !reflect.DeepEqual(retained.Domains, domains) || state() != discoveryAfter || resolveCalls.Load() != 1 {
		t.Fatal("discovered provider did not retain original approved metadata independently of remote change")
	}
}
