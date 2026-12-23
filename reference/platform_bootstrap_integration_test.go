//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"

	auditpg "github.com/faustbrian/go-audit/postgres"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestReferencePostgresPlatformBootstrapHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, adminAuthorizationHTTP: true, platformBootstrap: true,
	}, true)
}

// referencePlatformBootstrapSetup builds the deployment setup owner the way
// deploy tooling does, outside the serving graph, with the provisioned
// bootstrap capability's digest.
func referencePlatformBootstrapSetup(t *testing.T, f liveStores, config reference.StoreConfiguration, capability []byte) (*kernel.PlatformCatalogSetup, *kernel.PlatformCatalog) {
	t.Helper()
	a := config.AdminAuthorization
	catalog, err := kernel.NewPlatformCatalog(f.pool, kernel.PlatformCatalogConfig{GlobalAuthorityID: a.GlobalAuthorityID, MaximumDuration: a.CatalogDuration})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: a.Coordinator.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	receipts := kernel.CommandQueryPolicy{Authorization: referenceCatalogSetupPolicy{}, Clock: clock.System{}, PolicyVersion: 9}
	coordinator := a.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &receipts, &receipts
	setup, err := kernel.NewPlatformCatalogSetup(f.pool, domain, kernel.PlatformCatalogSetupConfig{
		Coordinator: coordinator, Audit: audits, Lifecycle: outbox, Catalog: catalog, ControlPlaneTenantID: otpTenant,
		PolicyID: "reference-catalog-setup", AuditRetentionVersion: 1, KeyAuthority: [32]byte{233}, Clock: clock.System{},
		BootstrapCapability: sha256.Sum256(capability),
	})
	if err != nil {
		t.Fatal(err)
	}
	return setup, catalog
}

// proveReferencePlatformBootstrapHTTPS makes the deployment's first platform
// administrator through the out-of-band bootstrap, on a graph whose catalog
// was never initialized, and proves the granted role is the authority the
// platform HTTPS routes act on.
func proveReferencePlatformBootstrapHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, config reference.StoreConfiguration, policy *referenceAdminAuthorizationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	// The platform policy allows exactly the users holding the built-in
	// administrator role, as the catalog grants it.
	policy.platformRoles = func(ctx context.Context, user identity.UserID) bool {
		var holds bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.user_role_assignments WHERE tenant_id=$1 AND user_id=$2 AND role_ids ? $3)`, otpTenant, string(user), string(kernel.PlatformAdministratorRoleID)).Scan(&holds); err != nil {
			t.Error(err)
			return false
		}
		return holds
	}
	capability := []byte("reference-platform-bootstrap-capability")
	setup, catalog := referencePlatformBootstrapSetup(t, f, config, capability)
	operator := authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: referenceCatalogOperator}
	if _, done, err := setup.BootstrapStatus(ctx); err != nil || done {
		t.Fatal("a fresh deployment reports a bootstrap", done, err)
	}
	authority := func(user identity.UserID) string {
		t.Helper()
		var version string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT authority_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&version); err != nil {
			t.Fatal(err)
		}
		return version
	}
	transport := *client
	transport.Jar = nil
	var bootstrapped identity.UserID
	// Bootstrap after the administrator enrolled MFA and before its signin,
	// so the session it then gets reflects the granted role.
	bootstrap := func(human organizationTestHuman) {
		bootstrapped = human.user
		before := authority(human.user)
		if _, err := setup.BootstrapAdministrator(ctx, kernel.PlatformBootstrapRequest{Operator: operator, Capability: []byte("wrong-capability"), Administrator: human.user}); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("a wrong bootstrap capability was not refused", err)
		}
		if _, err := catalog.Snapshot(ctx); err == nil || authority(human.user) != before {
			t.Fatal("a refused bootstrap wrote the catalog or the administrator")
		}
		if _, err := setup.BootstrapAdministrator(ctx, kernel.PlatformBootstrapRequest{Operator: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(human.user)}, Capability: capability, Administrator: human.user}); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("a user operator was not refused", err)
		}
		out, err := setup.BootstrapAdministrator(ctx, kernel.PlatformBootstrapRequest{Operator: operator, Capability: capability, Administrator: human.user})
		if err != nil || !out.Disabled || out.Administrator != human.user || !slices.Equal(out.Roles, []authorization.RoleID{kernel.PlatformAdministratorRoleID}) || out.CatalogPolicyVersion != 1 || out.AuditEventID == "" || authority(human.user) == before {
			t.Fatal("bootstrap did not make the first platform administrator", out, err)
		}
		snapshot, err := catalog.Snapshot(ctx)
		if err != nil || snapshot.PolicyVersion != 1 {
			t.Fatal("bootstrap did not seed the catalog", snapshot, err)
		}
		status, done, err := setup.BootstrapStatus(ctx)
		if err != nil || !done || !status.Disabled || status.Administrator != human.user || status.AuditEventID != out.AuditEventID {
			t.Fatal("bootstrap status does not report the recorded bootstrap", status, done, err)
		}
		if _, err := setup.BootstrapAdministrator(ctx, kernel.PlatformBootstrapRequest{Operator: operator, Capability: capability, Administrator: human.user}); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("a second bootstrap was not refused", err)
		}
	}
	adminCookies, adminCSRF := referenceImpersonationAdmin(t, context.WithValue(ctx, referenceAdminBeforeSigninKey{}, bootstrap), &transport, base, origin, features, workers, messages, "platform-bootstrap-administrator")
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "platform-bootstrap-other")
	if bootstrapped == "" {
		t.Fatal("bootstrap never ran")
	}
	create := func(cookies []*http.Cookie, csrf, key string) (int, map[string]any) {
		t.Helper()
		wire, err := json.Marshal(map[string]any{"statement": map[string]any{"resource_type": "document", "action": "document.read", "conditions": []any{}}})
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/platform/permission-statement/create", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("X-CSRF-Token", csrf)
		request.Header.Set("Idempotency-Key", key)
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(io.LimitReader(response.Body, 16385))
		_ = response.Body.Close()
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal("platform response is not JSON", response.StatusCode, string(data))
		}
		return response.StatusCode, out
	}
	// The bootstrapped administrator changes the catalog over HTTPS at the
	// revision bootstrap seeded; another administrator, without the role, is
	// refused.
	if status, body := create(adminCookies, adminCSRF, "bootstrap-administrator-create"); status != http.StatusOK || body["policy_version"] != float64(2) {
		t.Fatal("the bootstrapped administrator could not change the catalog", status, body)
	}
	if status, body := create(otherCookies, otherCSRF, "bootstrap-other-create"); status != http.StatusForbidden || body["error"] != "forbidden" {
		t.Fatal("an administrator without the bootstrapped role changed the catalog", status, body)
	}
}
