//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const referenceOAuth2RoleSnapshotContract = "reference-complete-role-response-v1"

func TestReferencePostgresEnterpriseOAuth2RoleSnapshotJourney(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOAuth2: true, enterpriseOAuth2RoleSnapshot: true,
	})
}

func configureReferenceEnterpriseOAuth2RoleSnapshot(t *testing.T, c *reference.StoreConfiguration, provider *referenceEnterpriseIssuer) {
	t.Helper()
	roleID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	c.Organization.Core.DynamicRoles = organization.DynamicRoleConfig{Version: 1, MaximumRoles: 10,
		Catalog: []organization.Permission{{ID: "document-read", Action: "document.read", ResourceType: "document"}}}
	c.HTTPOrganization.RoleCreate, c.HTTPOrganization.PermissionCheck = true, true
	snapshot, err := sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{
		EndpointContractID: referenceOAuth2RoleSnapshotContract, SnapshotClaim: "role_snapshot_at", MaximumAge: 20 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 1, Issuer: provider.server.URL,
		SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailUnverified, RoleSnapshot: snapshot})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	profile := c.EnterpriseOAuth2.Profile
	c.EnterpriseOAuth2.RoleSnapshot = &ssopg.StaticOAuth2RoleSnapshotMapping{OrganizationID: profile.OrganizationID,
		ProviderID: profile.ProviderID, Mapping: mapping, IdentityProof: proof,
		Rules: []ssopg.StaticOAuth2RoleRule{{ClaimName: "document_reader", RoleID: organization.ID(roleID)}}}
}

type referenceOAuth2RoleSnapshotState struct {
	grant, authorization string
	roles                int
	graph                referenceEnterpriseJITCounts
}

func readReferenceOAuth2RoleSnapshotState(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies, selected enterpriseProvisioned) referenceOAuth2RoleSnapshotState {
	t.Helper()
	got := referenceOAuth2RoleSnapshotState{graph: readReferenceEnterpriseJITCounts(t, ctx, deps, selected)}
	var exact bool
	err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT to_jsonb(g)::text,m.authorization_version::text,cardinality(g.role_ids),
g.evidence_kind='oauth2-provider-role-snapshot' AND g.assertion_issued_at IS NULL
AND g.snapshot_contract_id=$4 AND g.snapshot_policy_version=1 AND g.snapshot_at IS NOT NULL
AND g.provider_generation=s.generation AND g.mapping_version=s.mapping_version AND g.organization_member_version=m.version
FROM organization.provider_role_grants g JOIN organization.provider_role_sources s USING(tenant_id,organization_id,provider_id)
JOIN organization.memberships m USING(tenant_id,organization_id,user_id)
WHERE g.tenant_id=$1 AND g.organization_id=$2 AND g.provider_id=$3 AND g.user_id=$5`,
		otpTenant, string(selected.organization), string(selected.provider), referenceOAuth2RoleSnapshotContract, string(selected.user)).
		Scan(&got.grant, &got.authorization, &got.roles, &exact)
	if err != nil || !exact {
		t.Fatal("Reference callback lost original member/source generation or distinct endpoint snapshot evidence", err)
	}
	return got
}

func assertReferenceOAuth2RoleSnapshotPermission(t *testing.T, ctx context.Context, client *http.Client, origin string, selected enterpriseProvisioned, epoch uint64, want authorization.Outcome) {
	t.Helper()
	query := url.Values{"organizationID": {string(selected.organization)}, "organizationVersion": {strconv.FormatUint(epoch, 10)},
		"action": {"document.read"}, "resourceType": {"document"}, "resourceID": {"one"}}
	var result organizationhttp.PermissionCheckResponse
	enterpriseOrganizationRequest(t, ctx, client, origin, selected, http.MethodGet, "/v1/organization/permission-check?"+query.Encode(), nil, "", &result)
	if result.Decision != want.String() || result.OrganizationVersion != epoch {
		t.Fatal("public effective permission did not follow native OAuth2 snapshot owner", result.Decision, result.OrganizationVersion)
	}
}

func proveReferenceEnterpriseOAuth2RoleSnapshotGrant(t *testing.T, ctx context.Context, base *http.Client, origin string,
	features reference.FeatureSet, provider *referenceEnterpriseIssuer, selected enterpriseProvisioned, roleEpoch uint64, deps reference.ReferenceDependencies) referenceOAuth2RoleSnapshotState {
	t.Helper()
	assertReferenceOAuth2RoleSnapshotPermission(t, ctx, base, origin, selected, roleEpoch, authorization.Deny)
	before := readReferenceEnterpriseJITCounts(t, ctx, deps, selected)
	provider.mux.Lock()
	provider.assertedClaims = map[string]any{"role_snapshot_at": time.Now().UTC().Unix(), "document_reader": true}
	provider.mux.Unlock()
	proveReferenceEnterpriseOIDCCookieJourney(t, ctx, base, origin, features, provider, selected, nil,
		func(identity.UserID, *http.Cookie, string) {
			assertReferenceOAuth2RoleSnapshotPermission(t, ctx, base, origin, selected, roleEpoch+1, authorization.Allow)
		})
	granted := readReferenceOAuth2RoleSnapshotState(t, ctx, deps, selected)
	expected := before
	expected.sessions++
	expected.families++
	expected.issuances++
	expected.tokens++
	expected.version++
	if granted.roles != 1 || granted.graph != expected {
		t.Fatalf("selected role grant changed ordinary identity/member/factor graph or repeated session/vault effects: got=%+v want=%+v", granted.graph, expected)
	}
	for _, observation := range []string{"missing", "null", "string"} {
		proveReferenceEnterpriseOAuth2RoleSnapshotDenial(t, ctx, base, origin, provider, selected, deps, observation, 1)
	}
	assertReferenceOAuth2RoleSnapshotPermission(t, ctx, base, origin, selected, roleEpoch+1, authorization.Allow)
	return granted
}

func proveReferenceEnterpriseOAuth2RoleSnapshotWithdrawal(t *testing.T, ctx context.Context, base *http.Client, origin string,
	features reference.FeatureSet, provider *referenceEnterpriseIssuer, selected enterpriseProvisioned, roleEpoch uint64, deps reference.ReferenceDependencies, granted referenceOAuth2RoleSnapshotState) {
	t.Helper()
	provider.mux.Lock()
	provider.assertedClaims = map[string]any{"role_snapshot_at": time.Now().UTC().Unix(), "document_reader": false}
	provider.mux.Unlock()
	posts, identities := provider.posts.Load(), provider.identities.Load()
	client, callback := newReferenceOAuth2RoleSnapshotBrowser(t, ctx, base, origin, provider, selected)
	completed, err := client.Get(callback)
	if err != nil {
		t.Fatal("original withdrawal callback request failed", err)
	}
	_ = completed.Body.Close()
	if completed.StatusCode != http.StatusSeeOther || completed.Header.Get("Location") != origin+"/enterprise/complete" || len(completed.Cookies()) != 2 ||
		provider.posts.Load() != posts+1 || provider.identities.Load() != identities+1 {
		t.Fatal("explicit false did not commit one original cookie session and exchange", completed.StatusCode)
	}
	var bearer, csrf string
	for _, cookie := range completed.Cookies() {
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
			t.Fatal("withdrawal session lost original browser cookie scope")
		}
		if cookie.HttpOnly {
			bearer = cookie.Value
		} else if cookie.Name == "__Host-identity_csrf" {
			csrf = cookie.Value
		}
	}
	response, err := client.Get(origin + "/v1/session/get")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var current sessionhttp.GetResponse
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&current) != nil || !current.Authenticated ||
		current.Principal == nil || current.Session == nil || current.Principal.UserID != selected.user || current.Principal.TenantID != otpTenant || bearer == "" || csrf == "" {
		t.Fatal("withdrawal cookie did not authenticate the exact current linked member", response.StatusCode)
	}
	checkReferenceEnterpriseOrganization(t, ctx, features, bearer, current.Session.ID, "sso-oauth2", selected)
	assertReferenceOAuth2RoleSnapshotPermission(t, ctx, base, origin, selected, roleEpoch+2, authorization.Deny)
	withdrawn := readReferenceOAuth2RoleSnapshotState(t, ctx, deps, selected)
	expected := granted.graph
	expected.sessions++
	expected.families++
	expected.issuances++
	expected.tokens++
	expected.version++
	if withdrawn.roles != 0 || withdrawn.graph != expected || withdrawn.authorization == granted.authorization {
		t.Fatalf("explicit false did not withdraw only the provider-owned set with its original session: got=%+v want=%+v", withdrawn.graph, expected)
	}
	replayed, err := client.Get(callback)
	if err != nil {
		t.Fatal(err)
	}
	_ = replayed.Body.Close()
	if replayed.StatusCode == http.StatusSeeOther || replayed.Header.Get("Location") != "" || len(replayed.Cookies()) != 0 ||
		provider.posts.Load() != posts+1 || provider.identities.Load() != identities+1 || readReferenceOAuth2RoleSnapshotState(t, ctx, deps, selected) != withdrawn {
		t.Fatal("withdrawal replay repeated original provider/role/session effects or disclosed custody")
	}
}

func proveReferenceEnterpriseOAuth2RoleSnapshotDenial(t *testing.T, ctx context.Context, base *http.Client, origin string,
	provider *referenceEnterpriseIssuer, selected enterpriseProvisioned, deps reference.ReferenceDependencies, observation string, expectedExchanges int32) {
	t.Helper()
	before := readReferenceOAuth2RoleSnapshotState(t, ctx, deps, selected)
	posts, identities := provider.posts.Load(), provider.identities.Load()
	claims := map[string]any{"role_snapshot_at": time.Now().UTC().Unix()}
	switch observation {
	case "null":
		claims["document_reader"] = nil
	case "string":
		claims["document_reader"] = "true"
	case "missing", "retained-only":
	default:
		t.Fatal("unsupported synthetic observation")
	}
	provider.mux.Lock()
	provider.assertedClaims = claims
	provider.mux.Unlock()
	client, callback := newReferenceOAuth2RoleSnapshotBrowser(t, ctx, base, origin, provider, selected)
	for range 2 {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, callback, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusForbidden || response.Header.Get("Location") != "" || len(response.Cookies()) != 0 ||
			provider.posts.Load() != posts+expectedExchanges || provider.identities.Load() != identities+expectedExchanges {
			t.Fatal("incomplete/retained-only callback or original replay disclosed custody, re-exchanged, or lost known denial", observation, response.StatusCode)
		}
	}
	if after := readReferenceOAuth2RoleSnapshotState(t, ctx, deps, selected); after != before {
		t.Fatal("incomplete/disabled snapshot changed existing role/member/session/vault effects", observation)
	}
}

func newReferenceOAuth2RoleSnapshotBrowser(t *testing.T, ctx context.Context, base *http.Client, origin string,
	provider *referenceEnterpriseIssuer, selected enterpriseProvisioned) (*http.Client, string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(path string, body []byte, key string, output any) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(output) != nil {
			t.Fatal("original OAuth2 role browser setup failed", path, response.StatusCode)
		}
	}
	var flow struct{ FlowID string }
	post("/v1/session/preauth-issue", []byte(`{"method":"sso-oauth2"}`), "", &flow)
	body, err := json.Marshal(map[string]string{"flowID": flow.FlowID, "commandID": string(enterpriseCommand(t)),
		"providerID": string(selected.provider), "domain": "enterprise.example", "callback": origin + "/enterprise/complete", "errorCallback": origin + "/enterprise/error"})
	if err != nil {
		t.Fatal(err)
	}
	var started struct{ AuthorizationURL, TransactionID string }
	post("/v1/sso/signin-start", body, "oauth2-role-browser-"+string(enterpriseCommand(t)), &started)
	external := *provider.server.Client()
	external.CheckRedirect = client.CheckRedirect
	authorized, err := external.Get(started.AuthorizationURL)
	if err != nil {
		t.Fatal("controlled synthetic OAuth2 authorization failed", err)
	}
	_ = authorized.Body.Close()
	callback := authorized.Header.Get("Location")
	if authorized.StatusCode != http.StatusSeeOther || !strings.HasPrefix(callback, origin+"/sso/oauth2/callback?") {
		t.Fatal("synthetic issuer changed original OAuth2 callback")
	}
	return &client, callback
}
