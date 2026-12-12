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
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresSSOProviderInventoryHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderInventoryHTTPS: true})
}

func proveReferenceSSOProviderInventoryHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	config reference.ReferenceConfig, features reference.FeatureSet, workers []deliverypg.WorkerConfig, originalClient *http.Client, originalBase string, cookies []*http.Cookie, csrf string,
) {
	t.Helper()
	if len(cookies) != 1 || !cookies[0].HttpOnly || csrf == "" {
		t.Fatal("provider inventory requires the genuine original browser cookie and its native signout synchronizer")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("parse original inventory browser token")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated || current.ValidateAt(time.Now()) != nil {
		t.Fatal("original inventory browser session is not current", err)
	}
	actor, err := current.Session.Bindings()
	if err != nil || actor.Authentication.Proof.Method != "password" {
		t.Fatal("inventory browser did not retain original password provenance", err)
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
			t.Fatal("real owner did not create its native inventory organization", err)
		}
		return created.OrganizationID
	}
	trusted := createOrganization("inventory-trusted")
	foreign := createOrganization("inventory-foreign")
	withoutPolicy := createOrganization("inventory-without-policy")
	c.HTTPOrganization, c.HTTPDirectorySync = nil, nil
	type graphSelection struct {
		organization    organization.ID
		browser         bool
		applyMigrations bool
	}
	compose := func(selection graphSelection) (reference.StoreSet, *httptest.Server, *http.Client) {
		t.Helper()
		selected := c
		selected.SSOProviderInventory = &reference.SSOProviderInventoryConfiguration{TenantID: otpTenant, OrganizationID: string(selection.organization),
			PolicyID: "reference-provider-inventory", KeyReference: "issue-envelope"}
		selected.HTTPSSOProviderInventory = nil
		if selection.browser {
			// The existing selected session HTTP owner already owns canonical safe
			// admission. Borrow that exact instance rather than create a budget.
			selected.HTTPSSOProviderInventory = &reference.HTTPSSOProviderInventoryConfiguration{}
		}
		stores, selectedFeatures := composeReferenceAPIKeyGraph(t, selected, deps, workers)
		if selection.applyMigrations {
			apply := applyRequest(t, ctx, stores, []reference.ModuleID{"organization/postgres", "sso/postgres"})
			apply.CommandID = enterpriseCommand(t)
			apply.IdempotencyKey = enterpriseKey(t, "provider-inventory-migrations")
			if result, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
				t.Fatal("apply actual selected provider inventory histories", err)
			}
		}
		if err := selectedFeatures.Initialize(ctx); err != nil {
			t.Fatal("initialize actual provider inventory graph", err)
		}
		server, err := reference.NewServer(config, deps, selectedFeatures)
		if err != nil {
			t.Fatal("compose actual browser provider inventory server", err)
		}
		if ready := server.Readiness(ctx); !ready.Ready {
			t.Fatal("provider inventory graph is not ready", ready.Failures)
		}
		api := httptest.NewTLSServer(server.Handler())
		t.Cleanup(api.Close)
		client := api.Client()
		client.Timeout = 5 * time.Second
		client.Jar = nil
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return stores, api, client
	}
	_, nativeOnly, nativeClient := compose(graphSelection{organization: trusted, applyMigrations: true})
	legacy := referenceSSOProviderUpdateSetup(t, f, c, deps, bearer)
	enforced, err := legacy.WithEnforcementPolicyMetadata()
	if err != nil {
		t.Fatal("select legitimate persisted enforcement metadata registration", err)
	}
	var expected []sso.Provider
	for _, protocol := range []string{"oidc", "oauth2"} {
		id := referenceSSOProviderUpdateRegister(t, ctx, enforced, string(trusted), protocol)
		observed, err := enforced.ProviderGet(ctx, sso.ProviderGetRequest{OrganizationID: string(trusted), ProviderID: sso.ProviderID(id)})
		if err != nil || observed.Provider.ID != id || observed.Provider.Protocol != protocol || observed.Provider.EnforcementVersion == 0 || observed.Provider.Enabled {
			t.Fatal("persisted native Get did not observe the legitimately registered enforcement revision", err)
		}
		expected = append(expected, observed.Provider)
	}
	slices.SortFunc(expected, func(a, b sso.Provider) int { return strings.Compare(a.ID, b.ID) })
	foreignProvider := referenceSSOProviderInventoryRegisterOIDC(t, ctx, enforced, foreign, "foreign")
	missingPolicyProvider := referenceSSOProviderInventoryRegisterOIDC(t, ctx, legacy, withoutPolicy, "without-policy")
	var absentPolicyRows int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM sso_providers.enforcement_policies WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(withoutPolicy)).Scan(&absentPolicyRows); err != nil || absentPolicyRows != 0 {
		t.Fatal("legacy registration unexpectedly supplied an enforcement policy", err)
	}
	selectedStores, api, client := compose(graphSelection{organization: trusted, browser: true})
	_, missingPolicyAPI, missingPolicyClient := compose(graphSelection{organization: withoutPolicy, browser: true})
	before := referenceSSOProviderInventoryState(t, ctx, f)
	if before.Credentials != 0 {
		t.Fatal("static provider inventory setup unexpectedly installed credentials")
	}
	type response struct {
		status int
		body   []byte
	}
	get := func(client *http.Client, base, path string, cookie *http.Cookie) response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", base)
		if cookie != nil {
			request.AddCookie(cookie)
		}
		result, err := client.Do(request)
		if err != nil {
			t.Fatal("real HTTPS provider inventory request", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(result.Body, (1<<20)+1))
		closeErr := result.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 1<<20 || result.TLS == nil || !result.TLS.HandshakeComplete {
			t.Fatal("provider inventory lost bounded TLS response ownership", readErr, closeErr)
		}
		if result.StatusCode != http.StatusNotFound && result.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("selected provider inventory permitted caching")
		}
		if len(result.Cookies()) != 0 || result.Header.Get("X-CSRF-Token") != "" || result.Header.Get("Location") != "" || result.Header.Get("Authorization") != "" {
			t.Fatal("provider inventory cached, redirected or issued browser credentials")
		}
		for _, secret := range []string{cookies[0].Value, csrf, "settings-idp.example", "inventory-idp.example", "issue-envelope"} {
			if bytes.Contains(body, []byte(secret)) {
				t.Fatal("provider inventory disclosed browser custody or non-public provider configuration")
			}
		}
		return response{status: result.StatusCode, body: body}
	}
	getPath := func(id string) string { return "/v1/sso/provider/get?providerID=" + url.QueryEscape(id) }
	listPath := func(org organization.ID, limit, cursor string) string {
		path := "/v1/sso/provider/list?organizationID=" + url.QueryEscape(string(org)) + "&limit=" + limit
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		return path
	}
	for _, path := range []string{getPath(expected[0].ID), listPath(trusted, "1", "")} {
		for _, graph := range []struct {
			client *http.Client
			base   string
		}{{originalClient, originalBase}, {nativeClient, nativeOnly.URL}} {
			if result := get(graph.client, graph.base, path, cookies[0]); result.status != http.StatusNotFound {
				t.Fatal("default-off or native-only graph exposed browser provider inventory", result.status)
			}
		}
	}
	for _, provider := range expected {
		result := get(client, api.URL, getPath(provider.ID), cookies[0])
		var envelope map[string]json.RawMessage
		if result.status != http.StatusOK || json.Unmarshal(result.body, &envelope) != nil || len(envelope) != 1 {
			t.Fatal("browser Get lost the exact safe native provider envelope", result.status)
		}
		assertReferenceSSOProviderInventoryProjection(t, envelope["provider"], provider)
	}
	readPage := func(limit, cursor string, want []sso.Provider, next string) response {
		t.Helper()
		result := get(client, api.URL, listPath(trusted, limit, cursor), cookies[0])
		var envelope map[string]json.RawMessage
		var page []json.RawMessage
		var continuation string
		if result.status != http.StatusOK || json.Unmarshal(result.body, &envelope) != nil || json.Unmarshal(envelope["page"], &page) != nil || len(page) != len(want) {
			t.Fatal("browser inventory returned an unbounded or incorrectly partitioned page", result.status)
		}
		if raw, present := envelope["nextCursor"]; present {
			if json.Unmarshal(raw, &continuation) != nil || len(envelope) != 2 {
				t.Fatal("browser inventory returned noncanonical continuation metadata")
			}
		} else if len(envelope) != 1 {
			t.Fatal("browser inventory disclosed unrelated top-level fields")
		}
		if continuation != next {
			t.Fatal("browser inventory changed its exact native continuation")
		}
		for i, provider := range want {
			assertReferenceSSOProviderInventoryProjection(t, page[i], provider)
		}
		return result
	}
	first := readPage("1", "", expected[:1], expected[0].ID)
	if repeated := readPage("1", "", expected[:1], expected[0].ID); !bytes.Equal(first.body, repeated.body) {
		t.Fatal("stable first inventory page changed without a native provider mutation")
	}
	readPage("1", expected[0].ID, expected[1:], "")
	readPage("2", "", expected, "")
	readPage("1", expected[1].ID, nil, "")
	for _, path := range []string{getPath(string(foreignProvider)), getPath("missing-provider"), listPath(foreign, "1", "")} {
		if result := get(client, api.URL, path, cookies[0]); result.status != http.StatusForbidden || string(result.body) != "{\"error\":\"forbidden\"}\n" {
			t.Fatal("foreign organization or missing provider escaped uniform inventory denial", result.status)
		}
	}
	for _, limit := range []string{"0", "101"} {
		if result := get(client, api.URL, listPath(trusted, limit, ""), cookies[0]); result.status != http.StatusBadRequest {
			t.Fatal("browser inventory admitted an out-of-range page", result.status)
		}
	}
	for _, path := range []string{getPath(string(missingPolicyProvider)), listPath(withoutPolicy, "1", "")} {
		if result := get(missingPolicyClient, missingPolicyAPI.URL, path, cookies[0]); result.status != http.StatusServiceUnavailable || string(result.body) != "{\"error\":\"unavailable\"}\n" {
			t.Fatal("absent persisted enforcement policy became browser inventory metadata", result.status)
		}
	}
	if result := get(client, api.URL, getPath(expected[0].ID), nil); result.status != http.StatusForbidden {
		t.Fatal("provider inventory admitted a request without original browser custody", result.status)
	}
	if after := referenceSSOProviderInventoryState(t, ctx, f); !reflect.DeepEqual(before, after) {
		t.Fatal("browser inventory changed provider, policy, credential, command or session issuance state")
	}
	proof, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	id := enterpriseCommand(t)
	signedOut, err := sessions.SignOut(ctx, session.SignOutRequest{TenantID: otpTenant, CommandID: id, CorrelationID: string(id), Transport: session.CredentialCookie, Credential: credential}, proof)
	if err != nil || !signedOut.SignedOut || signedOut.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("native signout did not withdraw original inventory browser authority", err)
	}
	for _, path := range []string{getPath(expected[0].ID), listPath(trusted, "1", expected[0].ID)} {
		if result := get(client, api.URL, path, cookies[0]); result.status != http.StatusForbidden || string(result.body) != "{\"error\":\"forbidden\"}\n" {
			t.Fatal("revoked original cookie retained Get or continuation authority", result.status)
		}
	}
	if after := referenceSSOProviderInventoryState(t, ctx, f); !reflect.DeepEqual(before, after) {
		t.Fatal("revoked inventory requests changed provider state or issued a replacement session")
	}
	if err := selectedStores.Close(ctx); err != nil {
		t.Fatal("close selected inventory graph", err)
	}
	if result := get(client, api.URL, getPath(expected[0].ID), cookies[0]); result.status != http.StatusServiceUnavailable {
		t.Fatal("retained provider inventory HTTP survived graph close", result.status)
	}
}

func referenceSSOProviderInventoryRegisterOIDC(t *testing.T, ctx context.Context, setup *ssopg.ProviderService, org organization.ID, partition string) sso.ProviderID {
	t.Helper()
	issuer := "https://" + partition + ".inventory-idp.example"
	metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: issuer,
		AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys"})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := setup.ProviderRegisterOidc(ctx, sso.ProviderRegisterOidcRequest{OrganizationID: string(org), CommandID: enterpriseCommand(t),
		Issuer: issuer, StaticMetadata: metadata, Mapping: mapping, Domains: []string{partition + ".inventory.example.invalid"},
		IdempotencyKey: enterpriseKey(t, "provider-inventory-register-"+partition)})
	if err != nil || registered.Provider.ID == "" || registered.Provider.Enabled || registered.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native provider registration did not establish the genuine inventory partition", err)
	}
	return sso.ProviderID(registered.Provider.ID)
}

type referenceSSOProviderInventoryProjection struct {
	ID                 string   `json:"id"`
	OrganizationID     string   `json:"organizationID"`
	Protocol           string   `json:"protocol"`
	Version            uint64   `json:"version"`
	Enabled            bool     `json:"enabled"`
	VerifiedDomains    []string `json:"verifiedDomains"`
	MappingVersion     uint64   `json:"mappingVersion"`
	EnforcementVersion uint64   `json:"enforcementVersion"`
}

func assertReferenceSSOProviderInventoryProjection(t *testing.T, raw []byte, expected sso.Provider) {
	t.Helper()
	var fields map[string]json.RawMessage
	var actual referenceSSOProviderInventoryProjection
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 8 || json.Unmarshal(raw, &actual) != nil {
		t.Fatal("browser provider metadata did not contain exactly the public safe fields")
	}
	for _, field := range []string{"id", "organizationID", "protocol", "version", "enabled", "verifiedDomains", "mappingVersion", "enforcementVersion"} {
		if _, present := fields[field]; !present {
			t.Fatal("browser provider metadata omitted a required safe field", field)
		}
	}
	want := referenceSSOProviderInventoryProjection{ID: expected.ID, OrganizationID: expected.OrganizationID, Protocol: expected.Protocol,
		Version: expected.Version, Enabled: expected.Enabled, VerifiedDomains: append([]string{}, expected.VerifiedDomains...),
		MappingVersion: expected.MappingVersion, EnforcementVersion: expected.EnforcementVersion}
	if !reflect.DeepEqual(actual, want) {
		t.Fatal("browser provider metadata differed from the independent persisted native Get oracle")
	}
}

type referenceSSOProviderInventorySnapshot struct {
	Providers, Policies                                 []byte
	Credentials, Commands, Effects, Issuances, Sessions int
}

func referenceSSOProviderInventoryState(t *testing.T, ctx context.Context, f liveStores) referenceSSOProviderInventorySnapshot {
	t.Helper()
	var result referenceSSOProviderInventorySnapshot
	err := f.pool.Raw().QueryRow(ctx, `SELECT
		(SELECT COALESCE(jsonb_agg(to_jsonb(p) ORDER BY p.tenant_id,p.organization_id,p.provider_id),'[]'::jsonb) FROM sso_providers.providers p),
		(SELECT COALESCE(jsonb_agg(to_jsonb(p) ORDER BY p.tenant_id,p.organization_id),'[]'::jsonb) FROM sso_providers.enforcement_policies p),
		(SELECT count(*) FROM sso_providers.credentials),
		(SELECT count(*) FROM identity.commands WHERE purpose LIKE 'identity.sso.provider.%'),
		(SELECT count(*) FROM sso_providers.command_effects),
		(SELECT count(*) FROM session_store.session_issuances),
		(SELECT count(*) FROM session_store.sessions)`).
		Scan(&result.Providers, &result.Policies, &result.Credentials, &result.Commands, &result.Effects, &result.Issuances, &result.Sessions)
	if err != nil {
		t.Fatal("observe unchanged native inventory, credential and session issuance state", err)
	}
	return result
}
