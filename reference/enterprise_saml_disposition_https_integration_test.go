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
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresEnterpriseSAMLDispositionHTTPS(t *testing.T) {
	for _, mode := range []sso.ActiveTransactionDispositionMode{sso.ActiveTransactionDrain, sso.ActiveTransactionRevoke} {
		t.Run(string(mode), func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, ssoProviderDisableHTTPS: "saml", ssoProviderDisableSAMLDispositionHTTPS: string(mode),
			})
		})
	}
}

func proveReferenceEnterpriseSAMLDispositionHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, adminCookies []*http.Cookie, adminCSRF, disposition string,
) {
	t.Helper()
	mode := sso.ActiveTransactionDispositionMode(disposition)
	if mode != sso.ActiveTransactionDrain && mode != sso.ActiveTransactionRevoke {
		t.Fatal("SAML disposition witness requires drain or revoke")
	}
	if len(adminCookies) != 1 || !adminCookies[0].HttpOnly || adminCSRF == "" {
		t.Fatal("SAML disposition requires the original MFA-backed administrator browser")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(adminCookies[0].Value)
	if err != nil {
		t.Fatal("parse original administrator browser token")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || current.ValidateAt(time.Now()) != nil {
		t.Fatal("SAML disposition administrator is not current", err)
	}
	actor, err := current.Session.Bindings()
	if err != nil || actor.Authentication.Proof.Method != "password" {
		t.Fatal("SAML disposition administrator lost password provenance", err)
	}
	owner := referenceEnforcementAdminFixture{configuration: c, owner: actor.UserID}
	bearer := owner.enforcementProviderBearer(t, ctx, f, features)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := organizations.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
		IdempotencyKey: enterpriseKey(t, "saml-disposition-organization"), Name: "SAML disposition", Slug: "saml-disposition", CorrelationID: "saml-disposition"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID == "" {
		t.Fatal("administrator did not create its native organization", err)
	}
	current, err = sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || current.ValidateAt(time.Now()) != nil {
		t.Fatal("organization preparation lost current administrator custody", err)
	}
	actor, err = current.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := actor.Authority.Bindings()
	if err != nil || authority.Authorization.Version == 0 {
		t.Fatal("administrator lost native authorization epoch", err)
	}
	var now time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	policy := referenceSSOProviderDisableAuthorization{referenceSSOProviderUpdatePolicy(t, actor.UserID, created.OrganizationID, authority.Authorization.Version, now.Add(2*time.Minute))}
	native := c
	native.HTTPOrganization, native.HTTPDirectorySync = nil, nil
	native.SSOProviderDisable = &reference.SSOProviderDisableConfiguration{TenantID: otpTenant, OrganizationID: string(created.OrganizationID), Protocol: "saml",
		PolicyID: "reference-provider-disable", KeyReference: "issue-envelope", Authorization: policy}
	nativeStores, nativeFeatures := composeReferenceAPIKeyGraph(t, native, deps, workers)
	bootstrap := applyRequest(t, ctx, nativeStores, []reference.ModuleID{"organization/postgres", "sso/postgres"})
	bootstrap.CommandID = enterpriseCommand(t)
	bootstrap.IdempotencyKey = enterpriseKey(t, "saml-disposition-native-migrations")
	if out, err := nativeStores.ReferenceMigrationApply(ctx, bootstrap); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("apply native SAML management predecessors before provider setup", err)
	}
	if err := nativeFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	owner.organization = created.OrganizationID
	owner.activation = &referenceEnforcementActivationFixture{domain: "saml-disposition.example.invalid"}
	domain := owner.enforcementDomainProof(t, ctx, f, bearer, referenceEnforcementProvisionPolicy{owner: actor.UserID, org: created.OrganizationID})
	view, err := organizations.Get(ctx, organization.ReadRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
		OrganizationID: created.OrganizationID, CorrelationID: "saml-disposition-member-predecessor"})
	if err != nil {
		t.Fatal("read the real organization predecessor after domain verification", err)
	}
	member, _ := seedEnterpriseAdministrator(t, ctx, f.pool, c)
	added, err := organizations.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: bearer},
		IdempotencyKey: enterpriseKey(t, "saml-disposition-member"), OrganizationID: created.OrganizationID, OrganizationVersion: view.Organization.Version,
		UserID: member, Role: organization.RoleMember, CorrelationID: "saml-disposition"}, "127.0.0.1")
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("administrator did not admit the pre-existing linked-only member", err)
	}
	api := httptest.NewUnstartedServer(nil)
	t.Cleanup(api.Close)
	origin := "https://" + api.Listener.Addr().String()
	idp := newReferenceSAMLIdPFixture(t, time.Now().UTC())
	_, provider := referenceSSOProviderDisableSAMLEnable(t, ctx, f, c, deps, bearer, created.OrganizationID, origin, domain, idp)
	selected := native
	selected.HTTPOrganization, selected.HTTPDirectorySync = nil, nil
	referenceSSOProviderDisableSAMLSelection(t, &selected, origin, ssopg.StaticSAMLLoginProfile{
		OrganizationID: created.OrganizationID, ProviderID: sso.ProviderID(provider), Domain: domain.Domain, TrustedOrigin: origin,
		ProviderVersion: 3, CredentialGeneration: 1, MappingVersion: 1,
	})
	selected.HTTPEnterpriseSAML.Metadata = true
	selected.HTTPSSOProviderDisable = &reference.HTTPSSOProviderDisableConfiguration{Origins: []identityhttp.Origin{identityhttp.Origin(origin)},
		AdminNamespace: "reference-saml-disposition", AdminKey: [32]byte{0xdb}, Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error {
			t.Error("healthy SAML disposition exhausted administrator admission")
			return ctx.Err()
		}}
	stores, selectedFeatures := composeReferenceAPIKeyGraph(t, selected, deps, workers)
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"organization/postgres", "sso/postgres", "identity/postgres", "identity/session/postgres", "identity/risk/postgres"})
	apply.CommandID = enterpriseCommand(t)
	apply.IdempotencyKey = enterpriseKey(t, "saml-disposition-migrations")
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the genuine co-selected SAML callback and disable histories", err)
	}
	linked := enterpriseProvisioned{user: member, organization: created.OrganizationID, provider: sso.ProviderID(provider)}
	seedReferenceSAMLLink(t, ctx, f.pool, linked, "https://saml-enable-idp.example")
	if err := selectedFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(config, deps, selectedFeatures)
	if err != nil {
		t.Fatal(err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("SAML disposition graph is not ready", ready.Failures)
	}
	api.Config.Handler = server.Handler()
	api.StartTLS()
	client := api.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path string, body io.Reader, decorate func(*http.Request)) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, origin+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if decorate != nil {
			decorate(r)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("SAML disposition HTTPS request failed", err)
		}
		t.Cleanup(func() { _ = response.Body.Close() })
		if response.TLS == nil || !response.TLS.HandshakeComplete {
			t.Fatal("SAML disposition lost HTTPS transport")
		}
		return response
	}
	providerPath := "/saml2/" + provider
	acsPath := providerPath + "/acs"
	metadata := request(http.MethodGet, providerPath+"/metadata", nil, nil)
	spKey := referenceSAMLMetadataCertificate(t, metadata, origin+providerPath+"/metadata", origin+acsPath, "", idp.certificateDER)
	start := request(http.MethodGet, providerPath+"/login", nil, func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Dest", "document")
	})
	if start.StatusCode != http.StatusSeeOther || !strings.HasPrefix(start.Header.Get("Location"), selected.HTTPEnterpriseSAML.AuthorizationEndpoint+"?") {
		t.Fatal("original SAML start did not disclose its signed Redirect", start.StatusCode)
	}
	correlations := start.Cookies()
	if len(correlations) != 1 || correlations[0].Name != "__Secure-identity_frontchannel" || correlations[0].Path != acsPath ||
		!correlations[0].Secure || !correlations[0].HttpOnly || correlations[0].SameSite != http.SameSiteNoneMode {
		t.Fatal("original SAML start did not retain exact browser custody")
	}
	requestID, entity, relay := originalReferenceSAMLRequest(t, start.Header.Get("Location"), origin+acsPath)
	if entity != origin+providerPath+"/metadata" {
		t.Fatal("original SAML request did not bind the published SP entity")
	}
	verifyReferenceSAMLRedirectSignature(t, spKey, start.Header.Get("Location"))
	encoded := idp.signedPOSTResponse(t, referenceSAMLResponseInput{RequestID: requestID, Issuer: "https://saml-enable-idp.example", Audience: entity,
		ACS: origin + acsPath, NameID: enterpriseProviderSubject, ResponseID: "_disposition_response", AssertionID: "_disposition_assertion", Now: time.Now().UTC()})
	form := url.Values{"SAMLResponse": {encoded}, "RelayState": {relay}}.Encode()
	body, err := json.Marshal(map[string]any{"providerID": provider, "expectedVersion": 3, "reason": "Retire this provider from new enterprise sign-ins", "activeTransactionDisposition": mode})
	if err != nil {
		t.Fatal(err)
	}
	disabled := request(http.MethodPost, "/v1/sso/provider/disable", bytes.NewReader(body), func(r *http.Request) {
		r.AddCookie(adminCookies[0])
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", adminCSRF)
		r.Header.Set("Content-Type", "application/json")
	})
	var result struct {
		Disabled   bool   `json:"disabled"`
		Active     uint32 `json:"activeTransactionCount"`
		Completion struct {
			Outcome string `json:"outcome"`
		} `json:"completion"`
	}
	if disabled.StatusCode != http.StatusOK || json.NewDecoder(disabled.Body).Decode(&result) != nil || !result.Disabled || result.Active != 1 || result.Completion.Outcome != "committed" || len(disabled.Cookies()) != 0 {
		t.Fatal("authorized HTTPS disable did not commit the original one-transaction disposition", disabled.StatusCode)
	}
	providerState := referenceSSOProviderDisableState(t, ctx, f, provider)
	referenceSSOProviderDisableSAMLStart(t, ctx, f, client, origin, provider, false)
	type effects struct{ sessions, issuances, callbacks, replay, audits, events, users, accounts int }
	counts := func() effects {
		t.Helper()
		var out effects
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1),
		(SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1),
		(SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.saml-acs' AND state='committed'),
		(SELECT count(*) FROM sso_providers.saml_replay_members),
		(SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.sso.login' AND outcome=1),
		(SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$1 AND m.topic='session.created.v1'),
		(SELECT count(*) FROM identity.users WHERE tenant_id=$1),
		(SELECT count(*) FROM identity.accounts WHERE tenant_id=$1)`, otpTenant).
			Scan(&out.sessions, &out.issuances, &out.callbacks, &out.replay, &out.audits, &out.events, &out.users, &out.accounts); err != nil {
			t.Fatal("read exact SAML session, callback, replay and linked-account effects", err)
		}
		return out
	}
	callback := func() *http.Response {
		return request(http.MethodPost, acsPath, strings.NewReader(form), func(r *http.Request) {
			r.AddCookie(correlations[0])
			r.Header.Set("Origin", string(selected.HTTPEnterpriseSAML.IdentityProviderOrigin))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		})
	}
	before := counts()
	completion := callback()
	after := counts()
	var sessionCookie *http.Cookie
	if mode == sso.ActiveTransactionDrain {
		if completion.StatusCode != http.StatusSeeOther || completion.Header.Get("Location") != selected.HTTPEnterpriseSAML.SuccessCallback || len(completion.Cookies()) != 3 || completion.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Fatal("drained original signed response did not release one browser session", completion.StatusCode)
		}
		var csrfDelivered, correlationDeleted bool
		for _, cookie := range completion.Cookies() {
			if cookie.Name == correlations[0].Name {
				correlationDeleted = cookie.Path == acsPath && cookie.MaxAge < 0
				continue
			}
			if cookie.Path != "/" || !cookie.Secure || cookie.Value == "" || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatal("drained response relaxed the normal session cookie policy")
			}
			if cookie.HttpOnly {
				sessionCookie = cookie
			} else if cookie.Name == "__Host-identity_csrf" {
				csrfDelivered = true
			}
		}
		if sessionCookie == nil || !csrfDelivered || !correlationDeleted {
			t.Fatal("drained response did not deliver separate session/CSRF cookies and erase original correlation")
		}
		expected := before
		expected.sessions++
		expected.issuances++
		expected.callbacks++
		expected.replay += 2
		expected.audits++
		expected.events++
		if after != expected {
			t.Fatal("drain did not commit exactly one linked-only SAML session and callback")
		}
	} else if completion.StatusCode != http.StatusForbidden || completion.Header.Get("Location") != "" || len(completion.Cookies()) != 0 || after != before {
		t.Fatal("revoked original response released a session or changed protected effects", completion.StatusCode)
	}
	read := request(http.MethodGet, "/v1/session/get", nil, func(r *http.Request) {
		if sessionCookie != nil {
			r.AddCookie(sessionCookie)
		}
	})
	var public sessionhttp.GetResponse
	wantAuthenticated := mode == sso.ActiveTransactionDrain
	if read.StatusCode != http.StatusOK || json.NewDecoder(read.Body).Decode(&public) != nil || public.Authenticated != wantAuthenticated {
		t.Fatal("session read did not consume only the session delivered by the original callback", read.StatusCode)
	}
	if wantAuthenticated {
		if public.Session == nil || public.Principal == nil || public.Principal.UserID != member || public.Principal.TenantID != otpTenant {
			t.Fatal("drained browser session did not authenticate the pre-existing linked member")
		}
		checkReferenceEnterpriseOrganization(t, ctx, selectedFeatures, sessionCookie.Value, public.Session.ID, "sso-saml", linked)
	}
	beforeDuplicate := counts()
	duplicate := callback()
	if duplicate.StatusCode != http.StatusForbidden || duplicate.Header.Get("Location") != "" || len(duplicate.Cookies()) != 0 || counts() != beforeDuplicate {
		t.Fatal("duplicate original signed response released credentials or changed protected effects", duplicate.StatusCode)
	}
	if state := referenceSSOProviderDisableState(t, ctx, f, provider); !reflect.DeepEqual(providerState, state) {
		t.Fatal("SAML callback altered the retained provider-disable result")
	}
}
