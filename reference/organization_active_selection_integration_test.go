//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	auth "github.com/faustbrian/go-authentication/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationActiveSelectionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationActiveSelection: true, postgresBaseline: true})
}

func proveReferenceOrganizationActiveSelection(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, config reference.ReferenceConfig, origin string, user identity.UserID) {
	t.Helper()
	signin, org := *c.PasswordSignin, *c.Organization
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin = &signin, nil
	c.Organization = &org
	org.ActiveSelection = true
	httpSession := *c.HTTPSession
	c.HTTPOrganization = &reference.HTTPOrganizationConfiguration{
		ActiveSet: true, ActiveGet: true, MemberActiveGet: true, SafeNamespace: "reference-organization-selection",
		EmergencyMaximumKeys: httpSession.EmergencyMaximumKeys, Degraded: httpSession.Degraded,
	}
	httpSession.Transport, httpSession.TrustedOrigins = session.CredentialBearer, nil
	c.HTTPSession = &httpSession

	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workers)
	// Registration, sessions and organizations were already installed by the
	// preceding graph. Enable only the new session-owned history on that store.
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/session/postgres"})
	apply.CommandID = "migration_org_active_selection_0001"
	apply.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("apply-org-active-selection"))
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("apply session selection history", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize exact-session selection", err)
	}
	first := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	second := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	if first.Bearer.Token() == second.Bearer.Token() {
		t.Fatal("two independent bearer sessions required")
	}
	owner, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	admission := organization.Authentication{TenantID: otpTenant, Bearer: first.Bearer}
	create := func(slug string) organization.ID {
		t.Helper()
		key, keyErr := identity.NewIdempotencyKey([]byte(slug))
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		result, err := owner.Create(ctx, organization.CreateOperationRequest{Authentication: admission, IdempotencyKey: key, Name: slug, Slug: slug, CorrelationID: slug}, "127.0.0.1")
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.OrganizationID == "" {
			t.Fatal("create a real owned organization", err)
		}
		return result.OrganizationID
	}
	one, two := create("selection-first"), create("selection-second")
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal("compose selected organization HTTPS", err)
	}
	api := httptest.NewTLSServer(server.Handler())
	t.Cleanup(api.Close)
	client := api.Client()
	client.Timeout = 5 * time.Second
	call := func(bearer, method, path, body, key string, want int, reply any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, api.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal("selected organization HTTPS", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(resp.Body, 8193))
		closeErr := resp.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 8192 || resp.Header.Get("Cache-Control") != "no-store" || len(resp.Cookies()) != 0 || bytes.Contains(payload, []byte(bearer)) {
			t.Fatal("response lost custody or caching guarantees")
		}
		if resp.StatusCode != want {
			var fields organizationhttp.MutationResponse
			_ = json.Unmarshal(payload, &fields)
			t.Fatalf("%s (%s): HTTP %d, want %d (committed=%t, has receipt=%t)", path, key, resp.StatusCode, want, fields.Committed, fields.CommandID != "")
		}
		if reply != nil && json.Unmarshal(payload, reply) != nil {
			t.Fatalf("%s: unreadable response", path)
		}
	}
	a, b := first.Bearer.Token(), second.Bearer.Token()
	expect := func(token string, want organization.ID) {
		t.Helper()
		var out organizationhttp.ActiveOrganizationResponse
		call(token, http.MethodGet, "/v1/organization/active-get", "", "", http.StatusOK, &out)
		if want == "" && (out.Selected || out.Organization != nil) || want != "" && (!out.Selected || out.Organization == nil || out.Organization.ID != want) {
			t.Fatal("read returned a different session selection")
		}
		var member organizationhttp.ActiveMemberResponse
		call(token, http.MethodGet, "/v1/organization/member/active-get", "", "", http.StatusOK, &member)
		if want == "" && (member.Selected || member.Membership != nil) || want != "" && (!member.Selected || member.Membership == nil || member.Membership.UserID != user || member.Membership.Role != organization.RoleOwner) {
			t.Fatal("active membership did not follow only this session")
		}
		memberNative, err := owner.GetActiveMember(ctx, organization.ActiveOrganizationReadRequest{Authentication: organization.Authentication{TenantID: otpTenant, Bearer: auth.NewBearerCredential(token)}, CorrelationID: "member-native-current"})
		if err != nil || memberNative.Selected != member.Selected || member.Selected && memberNative.Member.OrganizationID != want {
			t.Fatal("native active membership differs from HTTPS", err)
		}
	}
	if binary := os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_ACTIVE_SELECTION_BINARY"); binary != "" {
		if api.Certificate() == nil || !referenceAdminInventoryLoopbackOrigin(api.URL) {
			t.Fatal("external organization selection requires the disposable HTTPS server")
		}
		certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
		input := struct {
			Origin, Certificate, FirstBearer, SecondBearer, FirstOrganization, SecondOrganization string
		}{api.URL, string(certificate), a, b, string(one), string(two)}
		runExternalAdminConsumer(t, ctx, binary, input, "TestReferenceOrganizationActiveSelectionLoopback",
			"IDENTITYTEST_REFERENCE_ORGANIZATION_ACTIVE_SELECTION_STDIN", "identitytest organization active selection verified", "reference_organization_active_selection_test.go:")
		expect(a, "")
		expect(b, one)
		return
	}
	set := func(token string, id organization.ID, key string) organizationhttp.MutationResponse {
		t.Helper()
		intent := map[string]any{"organizationID": nil}
		if id != "" {
			intent["organizationID"] = id
		}
		payload, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		var out organizationhttp.MutationResponse
		call(token, http.MethodPost, "/v1/organization/active-set", string(payload), key, http.StatusOK, &out)
		if !out.Committed || out.CommandID == "" || out.OrganizationID != "" || out.BeforeVersion == 0 || out.AfterVersion != out.BeforeVersion+1 {
			t.Fatalf("selection did not return its committed adjacent session versions (selected: %t)", id != "")
		}
		return out
	}
	expect(a, "")
	expect(b, "")
	original := set(a, one, "select-first-on-a")
	expect(a, one)
	expect(b, "")
	set(b, one, "select-first-on-b")
	switched := set(a, two, "switch-second-on-a")
	if switched.BeforeVersion != original.AfterVersion {
		t.Fatal("switch did not follow the original session epoch")
	}
	replayed := set(a, one, "select-first-on-a")
	if replayed.CommandID != original.CommandID || replayed.BeforeVersion != original.BeforeVersion || replayed.AfterVersion != original.AfterVersion {
		t.Fatal("retry replaced the original command or session epoch")
	}
	expect(a, two)
	cleared := set(a, "", "clear-on-a")
	if cleared.BeforeVersion != switched.AfterVersion {
		t.Fatal("clearing did not follow the current session epoch")
	}
	expect(a, "")
	expect(b, one)
	var signout sessionhttp.SignOutResponse
	call(b, http.MethodPost, "/v1/session/signout", "{}", "", http.StatusOK, &signout)
	if !signout.SignedOut {
		t.Fatal("selected bearer session did not sign out")
	}
	call(b, http.MethodGet, "/v1/organization/active-get", "", "", http.StatusForbidden, nil)
	call(b, http.MethodGet, "/v1/organization/member/active-get", "", "", http.StatusForbidden, nil)
	expect(a, "")
}
