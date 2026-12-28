//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	authorizationhttp "github.com/faustbrian/go-identity/http/authorization"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func TestReferencePostgresAdminAuthorizationHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, adminAuthorizationHTTP: true,
	}, true)
}

// referenceAdminAuthorizationPolicy is the v5 administrative policy: admin
// may set roles on any user and on itself, and ask permission questions;
// the evaluated question allows document.read only for the target. onDecide
// runs once inside the next role set decision.
type referenceAdminAuthorizationPolicy struct {
	admin, target identity.UserID
	onDecide      func()
	decided       []string
	// platformAdmin may run the platform catalog actions on the control
	// plane; onPlatformDecide runs once inside the next platform decision.
	platformAdmin    identity.UserID
	onPlatformDecide func()
	// deleters may run identity.admin.user-delete; onDelete runs once
	// inside the next deletion decision.
	deleters map[identity.UserID]bool
	onDelete func()
	// platformRoles, when set, decides the platform actions from the
	// catalog roles the subject actually holds instead of platformAdmin.
	platformRoles func(context.Context, identity.UserID) bool
}

func (p *referenceAdminAuthorizationPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := d.Request
	p.decided = append(p.decided, string(r.Action)+"|"+string(r.Subject.ID)+"|"+string(r.Resource.Type))
	allow := false
	switch r.Action {
	case "identity.admin.user-role-set":
		if hook := p.onDecide; hook != nil {
			p.onDecide = nil
			hook()
		}
		allow = r.Subject.ID == authorization.SubjectID(p.admin) && r.Tenant == otpTenant
	case "identity.admin.permission-check":
		allow = r.Subject.ID == authorization.SubjectID(p.admin) && r.Tenant == otpTenant
	case "identity.admin.user-delete":
		if hook := p.onDelete; hook != nil {
			p.onDelete = nil
			hook()
		}
		allow = p.deleters[identity.UserID(r.Subject.ID)] && r.Tenant == otpTenant && r.Resource.Type == "identity.user"
	case "document.read":
		allow = r.Subject.ID == authorization.SubjectID(p.target)
	default:
		if strings.HasPrefix(string(r.Action), "identity.platform.") {
			if hook := p.onPlatformDecide; hook != nil {
				p.onPlatformDecide = nil
				hook()
			}
			allow = p.platformAdmin != "" && r.Subject.ID == authorization.SubjectID(p.platformAdmin) && r.Tenant == otpTenant && r.Resource.Type == "identity.platform"
			if p.platformRoles != nil {
				allow = r.Subject.Kind == authorization.SubjectUser && r.Tenant == otpTenant && r.Resource.Type == "identity.platform" && p.platformRoles(ctx, identity.UserID(r.Subject.ID))
			}
		}
	}
	outcome := authorization.Deny
	if allow {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
}

// referenceRoleSetReceiptPolicy allows identity.admin.user-role-set receipts
// for any user. That breadth is safe only because the kernel binds each
// receipt observation to the command's own actor, tenant and target record:
// an administrator can read only the receipts of commands it issued.
type referenceRoleSetReceiptPolicy struct{}

func (referenceRoleSetReceiptPolicy) Decide(ctx context.Context, d authzv3.DecisionContext) (authzv3.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authzv3.Decision{}, err
	}
	r := d.Request
	if r.Subject.Kind == authzv3.SubjectUser && (r.Action == "identity.admin.user-role-set" || r.Action == "identity.admin.user-delete") && r.Resource.Type == "identity.user" && r.Tenant == otpTenant {
		return authzv3.Decision{Outcome: authzv3.Allow, Revision: d.PolicyRevision}, nil
	}
	// Platform catalog commands are observed on identity.platform; their
	// drain rewrites on the holder. The kernel binds each observation to the
	// command's own actor and record.
	platform := strings.HasPrefix(string(r.Action), "identity.platform.") && r.Resource.Type == "identity.platform" || r.Action == "identity.platform.catalog-drain" && r.Resource.Type == "identity.user"
	if r.Subject.Kind == authzv3.SubjectUser && platform && r.Tenant == otpTenant {
		return authzv3.Decision{Outcome: authzv3.Allow, Revision: d.PolicyRevision}, nil
	}
	return authzv3.Decision{Outcome: authzv3.Deny, Revision: d.PolicyRevision}, nil
}

func configureReferenceAdminAuthorizationHTTP(t *testing.T, c *reference.StoreConfiguration, policy *referenceAdminAuthorizationPolicy) {
	t.Helper()
	receipts := kernel.CommandQueryPolicy{Authorization: referenceRoleSetReceiptPolicy{}, Clock: clock.System{}, PolicyVersion: 9}
	coordinator := c.PasswordSignin.Native.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &receipts, &receipts
	c.AdminAuthorization = &reference.AdminAuthorizationConfiguration{
		Coordinator: coordinator, Policy: policy, PolicyID: "reference-admin-authorization", ControlPlaneTenantID: otpTenant,
		GlobalAuthorityID: c.OTP.Store.GlobalAuthorityID, AuditRetentionVersion: 1, KeyAuthority: [32]byte{231},
		CatalogDuration: 2 * time.Second, SecurityLog: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		HTTP: &reference.HTTPAdminAuthorizationConfiguration{
			RoleSet: true, PermissionCheck: true, Platform: true, MaximumDuration: 3 * time.Second,
			AdminNamespace: "reference-authorization-admin", AdminKey: [32]byte{232},
			Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
				if event.Operation != "identity.admin.user-role-set" && event.Operation != "identity.admin.user-delete" && !strings.HasPrefix(string(event.Operation), "identity.platform.") {
					t.Error("authorization quota lost its exact operation")
				}
				return ctx.Err()
			},
			SafeNamespace: "reference-authorization-safe", EmergencyMaximumKeys: 1024,
			Degraded: func(ctx context.Context, _ identityhttp.SafeRateEvent) error { return ctx.Err() },
		},
	}
}

func proveReferenceAdminAuthorizationHTTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, config reference.StoreConfiguration, policy *referenceAdminAuthorizationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	adminCookies, adminCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "authorization-administrator")
	admin := organizationHumanFromSession(t, ctx, sessions, adminCookies, adminCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "authorization-unauthorized")
	other := organizationHumanFromSession(t, ctx, sessions, otherCookies, otherCSRF)
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "authorization-target")
	if admin.user == other.user || admin.user == target.user || other.user == target.user {
		t.Fatal("authorization proof needs three independent genuine humans")
	}
	policy.admin, policy.target = admin.user, target.user
	authority := func(user identity.UserID) uint64 {
		t.Helper()
		var version string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT authority_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&version); err != nil {
			t.Fatal(err)
		}
		n, err := strconv.ParseUint(version, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	send := func(method, path string, body any, cookies []*http.Cookie, csrf, key string) (int, map[string]any) {
		t.Helper()
		var reader io.Reader
		if body != nil {
			wire, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			reader = bytes.NewReader(wire)
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, reader)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
			request.Header.Set("X-CSRF-Token", csrf)
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("authorization HTTPS transport unavailable", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		_ = response.Body.Close()
		if readErr != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("authorization response violated bounded credential-free custody")
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal("authorization response is not JSON", response.StatusCode, string(data))
		}
		return response.StatusCode, out
	}
	// Reference never seeds the catalog: before initialization even the
	// administrator's question is unavailable.
	unseeded := "/v1/admin/permission-check?" + url.Values{"subject_kind": {"user"}, "subject_id": {string(target.user)}, "action": {"document.read"}, "resource_type": {"document"}}.Encode()
	if status, body := send(http.MethodGet, unseeded, nil, adminCookies, "", ""); status != http.StatusServiceUnavailable || body["error"] != "unavailable" {
		t.Fatal("uninitialized catalog answered a permission check", status, body)
	}
	if status, body := send(http.MethodPost, "/v1/admin/user-role-set", map[string]any{"user_id": string(target.user), "role_ids": []string{}, "permission_ids": []string{}, "expected_version": 1}, adminCookies, adminCSRF, "unseeded"); status != http.StatusServiceUnavailable || body["error"] != "unavailable" {
		t.Fatal("uninitialized catalog answered a role set", status, body)
	}
	initializeReferencePlatformCatalog(t, ctx, f, config, admin.user)
	// The administrator holds the built-in platform role it may grant.
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,$2,$3::jsonb,'[]',now())`, otpTenant, string(admin.user), `["`+string(kernel.PlatformAdministratorRoleID)+`"]`); err != nil {
		t.Fatal(err)
	}
	roleSet := func(user identity.UserID, roles []string, version uint64) map[string]any {
		return map[string]any{"user_id": string(user), "role_ids": roles, "permission_ids": []string{}, "expected_version": version}
	}
	question := "/v1/admin/permission-check?" + url.Values{"subject_kind": {"user"}, "subject_id": {string(target.user)}, "action": {"document.read"}, "resource_type": {"document"}}.Encode()

	// A non-administrator is refused on both routes.
	if status, body := send(http.MethodGet, question, nil, otherCookies, "", ""); status != http.StatusForbidden || body["error"] != "forbidden" {
		t.Fatal("non-administrator asked a permission question", status, body)
	}
	before := authority(target.user)
	if status, body := send(http.MethodPost, "/v1/admin/user-role-set", roleSet(target.user, []string{string(kernel.PlatformAdministratorRoleID)}, before), otherCookies, otherCSRF, "non-admin"); status != http.StatusOK || body["decision"].(map[string]any)["outcome"] != "deny" {
		t.Fatal("non-administrator role set not denied", status, body)
	}

	// The administrator reads the current revision through an allowed check.
	status, body := send(http.MethodGet, question, nil, adminCookies, "", "")
	decision, _ := body["decision"].(map[string]any)
	if status != http.StatusOK || decision["outcome"] != "allow" || decision["revision"] != float64(1) {
		t.Fatal("administrator permission check", status, body)
	}

	// Granting the held built-in role commits and re-evaluates the target's session.
	targetToken, err := session.ParseToken(target.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	targetCredential, err := session.NewCredential(session.CredentialCookie, targetToken)
	if err != nil {
		t.Fatal(err)
	}
	if observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: targetCredential}); err != nil || !observed.Authenticated {
		t.Fatal("target session not authenticated before the grant", err)
	}
	status, body = send(http.MethodPost, "/v1/admin/user-role-set", roleSet(target.user, []string{string(kernel.PlatformAdministratorRoleID)}, before), adminCookies, adminCSRF, "grant")
	if status != http.StatusOK || body["decision"].(map[string]any)["outcome"] != "allow" || body["authority_version"] != float64(before+1) {
		t.Fatal("administrator grant", status, body, policy.decided)
	}
	if again, replay := send(http.MethodPost, "/v1/admin/user-role-set", roleSet(target.user, []string{string(kernel.PlatformAdministratorRoleID)}, before), adminCookies, adminCSRF, "grant"); again != http.StatusOK || replay["authority_version"] != body["authority_version"] {
		t.Fatal("same-key retry did not replay the original grant", again, replay)
	}
	if authority(target.user) != before+1 {
		t.Fatal("grant did not advance the target's authority version")
	}
	if observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: targetCredential}); err != nil || observed.Authenticated {
		t.Fatal("target session survived its authority change", err)
	}

	// Granting itself a role it lacks is refused as escalation.
	self := authority(admin.user)
	if status, body := send(http.MethodPost, "/v1/admin/user-role-set", roleSet(admin.user, []string{string(kernel.PlatformAdministratorRoleID), "reference.auditor"}, self), adminCookies, adminCSRF, "escalate"); status != http.StatusOK || body["decision"].(map[string]any)["outcome"] != "deny" {
		t.Fatal("administrator escalated itself", status, body)
	}
	if authority(admin.user) != self {
		t.Fatal("refused escalation changed the administrator")
	}

	// An admission prepared for one request cannot execute another: the
	// in-Work recheck compares the bound intent and refuses.
	owner, prepared, csrfKey, err := reference.AdminRoleSetOwnerForTest(features, otpTenant)
	if err != nil {
		t.Fatal(err)
	}
	adminToken, err := session.ParseToken(adminCookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	adminCredential, err := session.NewCredential(session.CredentialCookie, adminToken)
	if err != nil {
		t.Fatal(err)
	}
	caller, err := prepared.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: adminCredential})
	if err != nil || !caller.Authenticated {
		t.Fatal("administrator session unavailable for preparation", err)
	}
	key, err := authorization.NewIdempotencyKey([]byte("intent-swap"))
	if err != nil {
		t.Fatal(err)
	}
	current := authority(target.user)
	asked := authorization.AdminUserRoleSetRequest{Actor: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(admin.user)}, Target: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target.user)}, RoleIDs: []authorization.RoleID{}, PermissionIDs: []authorization.StatementID{}, ExpectedVersion: current, IdempotencyKey: key}
	intent, err := authorizationhttp.RoleSetIntent(otpTenant, asked)
	if err != nil {
		t.Fatal(err)
	}
	csrfToken, err := session.ParseCSRFToken(adminCSRF)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := prepared.PrepareAdminRoleSet(caller, otpTenant, intent, csrfToken, csrfKey)
	if err != nil {
		t.Fatal("administrator admission not prepared", err)
	}
	swapped := asked
	swapped.RoleIDs = []authorization.RoleID{kernel.PlatformAdministratorRoleID}
	if _, err := owner.AdminUserRoleSetWithAdmission(ctx, swapped, admission); !roleSetKindIs(err, authorization.AdminUserRoleSetUnauthenticated) {
		t.Fatal("a request other than the prepared one executed", err)
	}
	if authority(target.user) != current {
		t.Fatal("refused intent swap changed the target")
	}

	// The platform catalog routes: the second genuine administrator runs
	// them and the first, whom the platform policy does not allow, is denied.
	// It ends by revoking the second administrator's session. The proof
	// reuses these two because a third password-MFA administrator cannot be
	// set up here: the fixture's CredentialMutation velocity profile allows
	// 5 per 15 minutes (its class maximum) and counts on the shared tenant
	// and network dimensions, so the third administrator's TOTP signin is
	// denied (403).
	proveReferencePlatformAuthorityHTTP(t, ctx, f, features, config, policy, &transport, base, origin, otherCookies, otherCSRF, adminCookies, adminCSRF, target.user)
	// The platform drains rewrote the target's assignment.
	current = authority(target.user)

	// The administrator's session is revoked after the route prepared its
	// admission and before the Work: the in-Work recheck refuses.
	policy.onDecide = func() {
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE `+config.Session.Native.Execution.Repository.Schema+`.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, otpTenant, admin.sessionID); err != nil {
			t.Error(err)
		}
	}
	if status, body := send(http.MethodPost, "/v1/admin/user-role-set", roleSet(target.user, []string{}, current), adminCookies, adminCSRF, "revoked-mid-request"); status != http.StatusForbidden || body["error"] != "forbidden" {
		t.Fatal("role set committed for a session revoked before its Work", status, body)
	}
	if authority(target.user) != current {
		t.Fatal("refused role set changed the target")
	}
}

func roleSetKindIs(err error, kind authorization.AdminUserRoleSetErrorKind) bool {
	var failure *authorization.AdminUserRoleSetError
	return errors.As(err, &failure) && failure.Kind() == kind
}

// proveReferencePlatformDeletionCancelReadiness proves the migrated admin
// authorization graph is ready with the platform delete-cancel history and
// fails closed without it.
func proveReferencePlatformDeletionCancelReadiness(t *testing.T, ctx context.Context, server *reference.Server, pool *database.Pool) {
	t.Helper()
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("migrated admin authorization graph is not ready", ready.Failures)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity.platform_deletion_cancels RENAME TO platform_deletion_cancels_fixture_missing`); err != nil {
		t.Fatal(err)
	}
	missing := server.Readiness(ctx)
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity.platform_deletion_cancels_fixture_missing RENAME TO platform_deletion_cancels`); err != nil {
		t.Fatal(err)
	}
	if missing.Ready || !server.Readiness(ctx).Ready {
		t.Fatal("readiness did not fail closed without the platform delete-cancel history")
	}
}
