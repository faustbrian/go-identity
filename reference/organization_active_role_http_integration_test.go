//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationActiveRoleDisplayHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		organization: true, organizationActiveRoleHTTP: true, postgresBaseline: true,
	})
}

// The ordinary fixture retains its existing policy for every other operation.
// This exact native display action is independently allowed or denied so the
// transport cannot infer read permission from the actor's static owner role.
type organizationActiveRoleHTTPPolicy struct {
	delegate authorization.Service
	denied   atomic.Bool
}

func (p *organizationActiveRoleHTTPPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if c.Request.Action == authorization.Action(organization.ActiveRoleGet) {
		outcome := authorization.Deny
		if !p.denied.Load() && string(c.Request.Tenant) == otpTenant && c.PolicyRevision == 9 && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Resource.Type == "organization" {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: c.PolicyRevision}, nil
	}
	return p.delegate.Decide(ctx, c)
}

func proveReferenceOrganizationActiveRoleHTTP(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, config reference.ReferenceConfig, origin string, user identity.UserID) {
	t.Helper()
	signin, org, httpSession := *c.PasswordSignin, *c.Organization, *c.HTTPSession
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin = &signin, nil
	org.ActiveSelection = true
	c.Organization = &org
	httpSession.Transport, httpSession.TrustedOrigins = session.CredentialBearer, nil
	c.HTTPSession = &httpSession
	c.HTTPOrganization = &reference.HTTPOrganizationConfiguration{
		ActiveSet: true, MemberActiveGet: true, MemberActiveRoleGet: true,
		SafeNamespace: "reference-active-role-display", EmergencyMaximumKeys: httpSession.EmergencyMaximumKeys, Degraded: httpSession.Degraded,
	}
	policy, ok := c.OTP.RequestKeys.Policy.Authorization.(*organizationActiveRoleHTTPPolicy)
	if !ok {
		t.Fatal("display proof must retain the fixture's original exact-action policy")
	}

	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workers)
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/session/postgres"})
	apply.CommandID = "migration_active_role_http_0001"
	var err error
	apply.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("apply-active-role-http"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the existing session selection history", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize native display graph", err)
	}
	first := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	second := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	owner, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("active-role-display-organization"))
	if err != nil {
		t.Fatal(err)
	}
	created, err := owner.Create(ctx, organization.CreateOperationRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: first.Bearer}, IdempotencyKey: key, Name: "Display organization", Slug: "active-role-display", CorrelationID: "active-role-create"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.OrganizationID == "" {
		t.Fatal("create ordinary organization through its existing owner", err)
	}
	reader, err := features.OrganizationActiveRoleDisplay()
	if err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal("compose selected display HTTPS", err)
	}
	api := httptest.NewTLSServer(server.Handler())
	t.Cleanup(api.Close)
	client := api.Client()
	client.Timeout = 5 * time.Second
	call := func(bearer, method, path, body, requestKey string, want int, reply any) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, api.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if requestKey != "" {
			req.Header.Set("Idempotency-Key", requestKey)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal("read selected display HTTPS", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(resp.Body, 16385))
		closeErr := resp.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 16384 || resp.Header.Get("Cache-Control") != "no-store" || len(resp.Cookies()) != 0 || bytes.Contains(payload, []byte(bearer)) {
			t.Fatal("display response lost its bounded no-store custody guarantees")
		}
		if resp.StatusCode != want {
			t.Fatalf("display request returned HTTP %d, want %d", resp.StatusCode, want)
		}
		for _, forbidden := range []string{`"sessionID"`, `"bearer"`, `"credential"`, `"proof"`} {
			if bytes.Contains(payload, []byte(forbidden)) {
				t.Fatal("display response exposed authentication custody")
			}
		}
		if reply != nil && json.Unmarshal(payload, reply) != nil {
			t.Fatal("display response is not the selected typed projection")
		}
		return payload
	}
	const path = "/v1/organization/member/active-role-get"
	expectNone := func(bearer string) {
		t.Helper()
		wire := call(bearer, http.MethodGet, path, "", "", http.StatusOK, nil)
		if strings.TrimSpace(string(wire)) != `{"selected":false,"role":null}` {
			t.Fatal("unselected session did not retain explicit none")
		}
	}
	expectNone(first.Bearer.Token())
	expectNone(second.Bearer.Token())
	selection, err := json.Marshal(map[string]any{"organizationID": created.OrganizationID})
	if err != nil {
		t.Fatal(err)
	}
	var selected organizationhttp.MutationResponse
	call(first.Bearer.Token(), http.MethodPost, "/v1/organization/active-set", string(selection), "active-role-select", http.StatusOK, &selected)
	if !selected.Committed {
		t.Fatal("existing native selection did not commit")
	}
	var displayed organizationhttp.ActiveRoleResponse
	call(first.Bearer.Token(), http.MethodGet, path, "", "", http.StatusOK, &displayed)
	native, err := reader.GetActiveRole(ctx, organization.ActiveOrganizationReadRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: auth.NewBearerCredential(first.Bearer.Token())}, CorrelationID: "active-role-native-compare"})
	if err != nil || !native.Selected || !displayed.Selected || displayed.Role == nil {
		t.Fatal("selected display differs from its guarded native owner", err)
	}
	view := displayed.Role
	if view.OrganizationID != created.OrganizationID || view.StaticRole.Role != organization.RoleOwner || view.StaticRole.PolicyID != native.StaticRole.PolicyID || view.StaticRole.PolicyVersion != native.StaticRole.PolicyVersion || view.OrganizationVersion != native.OrganizationVersion || view.MemberVersion != native.MemberVersion || view.MemberAuthorizationVersion != native.MemberAuthorizationVersion || view.DynamicPolicyVersion != native.DynamicPolicyVersion || view.TeamBindingsVersion != native.TeamBindingsVersion || view.DynamicRoles == nil || len(view.DynamicRoles) != 0 {
		t.Fatal("HTTP display lost static policy identity, current epochs or the explicit empty custom-role array")
	}
	policy.denied.Store(true)
	denial := call(first.Bearer.Token(), http.MethodGet, path, "", "", http.StatusForbidden, nil)
	if strings.TrimSpace(string(denial)) != `{"error":"forbidden"}` {
		t.Fatal("native policy denial disclosed a partial role display")
	}
	var member organizationhttp.ActiveMemberResponse
	call(first.Bearer.Token(), http.MethodGet, "/v1/organization/member/active-get", "", "", http.StatusOK, &member)
	if !member.Selected || member.Membership == nil || member.Membership.UserID != user || member.Membership.Role != organization.RoleOwner {
		t.Fatal("the distinct role action changed the existing active-member route")
	}
	policy.denied.Store(false)
	call(first.Bearer.Token(), http.MethodGet, path, "", "", http.StatusOK, &displayed)
	for _, query := range []string{"?organizationID=other", "?userID=other", "?sessionID=other"} {
		call(first.Bearer.Token(), http.MethodGet, path+query, "", "", http.StatusBadRequest, nil)
	}
	expectNone(second.Bearer.Token())
	if err := stores.Close(ctx); err != nil {
		t.Fatal("drain the existing graph", err)
	}
	call(first.Bearer.Token(), http.MethodGet, path, "", "", http.StatusServiceUnavailable, nil)
}
