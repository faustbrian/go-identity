//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresAdminUserDeleteHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, adminAuthorizationHTTP: true, adminUserDeleteHTTP: true,
	}, true)
}

// A deployment that declares no organizations needs no organization tables
// and deletes without a sole-owner check.
func TestReferencePostgresAdminUserDeleteWithoutOrganizationsHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, adminAuthorizationHTTP: true, adminUserDeleteHTTP: true, adminUserDeleteAbsentOrganizations: true,
	}, true)
}

// configureReferenceAdminUserDeleteHTTP adds the deletion owner and route to
// the administrative authorization graph, with a synthetic identity_delete
// manifest and shared organizations, or none when absent.
func configureReferenceAdminUserDeleteHTTP(t *testing.T, c *reference.StoreConfiguration, absent bool) {
	t.Helper()
	contracts := make(map[string]kernel.StatusConsumerContract)
	for _, owner := range identity.DeletionConsumers() {
		contracts[owner] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("reference-delete:" + owner))}
	}
	c.AdminAuthorization.UserDelete = &reference.AdminUserDeleteConfiguration{ConsumerContracts: contracts, RetentionPolicyVersion: 7, Reasons: []identity.PolicyReason{"abuse"}, Organizations: reference.OrganizationsShared}
	if absent {
		c.AdminAuthorization.UserDelete.Organizations = reference.OrganizationsAbsent
	}
	c.AdminAuthorization.HTTP.UserDelete = true
}

// installReferenceSharedOrganizations installs the organization owner's base
// history with its own runner, as a deployment running that owner beside this
// graph would. Until then the selected graph reports it required.
func installReferenceSharedOrganizations(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	request := reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"organization/postgres"}}
	check, err := stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationRequired {
		t.Fatal("shared organizations must stay required until their owner installs them", err, check.Statuses)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.OrganizationMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(organizationpg.MigrationSource{Version: 1}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the organization owner's base history", err)
	}
	check, err = stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("installed organizations did not satisfy readiness", err)
	}
}

func proveReferenceAdminUserDeleteHTTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, config reference.StoreConfiguration, policy *referenceAdminAuthorizationPolicy, client *http.Client, base, origin string, messages <-chan string, absent bool) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	adminCookies, adminCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "deletion-administrator")
	admin := organizationHumanFromSession(t, ctx, sessions, adminCookies, adminCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "deletion-unauthorized")
	other := organizationHumanFromSession(t, ctx, sessions, otherCookies, otherCSRF)
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "deletion-target")
	owner := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "deletion-owner")
	// The bound and transfer subjects need no session; the fixture's signup
	// velocity admits only so many genuine registrations.
	many, heir, archivist := identity.UserID("deletion-many"), identity.UserID("deletion-heir"), identity.UserID("deletion-archivist")
	if !absent {
		for _, user := range []identity.UserID{many, heir, archivist} {
			if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, otpTenant, string(user)); err != nil {
				t.Fatal(err)
			}
		}
	}
	policy.admin, policy.deleters = admin.user, map[identity.UserID]bool{admin.user: true}
	initializeReferencePlatformCatalog(t, ctx, f, config, admin.user)
	// The administrator is the only holder of the built-in platform role.
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,$2,$3::jsonb,'[]',now())`, otpTenant, string(admin.user), `["`+string(kernel.PlatformAdministratorRoleID)+`"]`); err != nil {
		t.Fatal(err)
	}
	// organizationRows inserts an organization in state with memberships of
	// role and state per user; the counts follow the active memberships.
	organizationRows := func(id, state string, members map[identity.UserID][2]string) {
		t.Helper()
		var active, owners int
		for _, m := range members {
			if m[1] == "active" {
				active++
				if m[0] == "owner" {
					owners++
				}
			}
		}
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) VALUES($1,$2::text,$2::text,$2::text,$3,1,$4,$5)`, otpTenant, id, state, active, owners); err != nil {
			t.Fatal(err)
		}
		for user, m := range members {
			if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES($1,$2,$3,$4,$5,1,1)`, otpTenant, id, string(user), m[0], m[1]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !absent {
		// The owner is the sole owner of an active organization.
		organizationRows("deletion-org", "active", map[identity.UserID][2]string{owner.user: {"owner", "active"}})
		// The target co-owns an active organization and has left a third:
		// neither makes it a sole owner.
		organizationRows("co-org", "active", map[identity.UserID][2]string{target.user: {"owner", "active"}, other.user: {"owner", "active"}})
		// The archivist solely owns an archived organization; deleting it
		// would leave nobody able to delete that organization.
		organizationRows("archived-org", "archived", map[identity.UserID][2]string{archivist: {"owner", "active"}})
		organizationRows("left-org", "active", map[identity.UserID][2]string{other.user: {"owner", "active"}, target.user: {"owner", "removed"}})
		// Many is a member of 201 organizations, one past the check's bound.
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) SELECT $1,'many-'||n,'many-'||n,'many-'||n,'active',1,2,1 FROM generate_series(1,201) n`, otpTenant); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) SELECT $1,'many-'||n,u,CASE WHEN u=$2::text THEN 'owner' ELSE 'member' END,'active',1,1 FROM generate_series(1,201) n CROSS JOIN unnest(ARRAY[$2::text,$3::text]) u`, otpTenant, string(other.user), string(many)); err != nil {
			t.Fatal(err)
		}
		// Heir is a member of an organization whose sole owner will transfer.
		organizationRows("heir-org", "active", map[identity.UserID][2]string{other.user: {"owner", "active"}, heir: {"member", "active"}})
	}
	versions := func(user identity.UserID) map[string]any {
		t.Helper()
		var texts [4]string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text,authority_version::text,privacy_epoch::text,legal_hold_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&texts[0], &texts[1], &texts[2], &texts[3]); err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"user_id": string(user), "reason": "abuse", "retention_policy_version": 7}
		for i, name := range []string{"expected_user_version", "expected_authority_version", "expected_privacy_epoch", "expected_legal_hold_version"} {
			n, err := strconv.ParseUint(texts[i], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			body[name] = n
		}
		return body
	}
	send := func(body map[string]any, cookies []*http.Cookie, csrf, key string) (int, map[string]any) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/admin/user-delete", bytes.NewReader(wire))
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
			t.Fatal("deletion HTTPS transport unavailable", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		_ = response.Body.Close()
		if readErr != nil || len(data) > 16384 || response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("deletion response violated bounded credential-free custody")
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal("deletion response is not JSON", response.StatusCode, string(data))
		}
		return response.StatusCode, out
	}
	pending := func(user identity.UserID) (string, int) {
		t.Helper()
		var status string
		var cascades int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT u.privacy_disposition,(SELECT count(*) FROM identity.deletion_cascades c WHERE c.tenant_id=u.tenant_id AND c.user_id=u.user_id AND c.operation='identity.admin.user-delete' AND c.request_key IS NULL) FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2`, otpTenant, string(user)).Scan(&status, &cascades); err != nil {
			t.Fatal(err)
		}
		return status, cascades
	}

	// A non-administrator is refused, and an administrator naming itself is
	// sent to the self-service route.
	if status, body := send(versions(target.user), otherCookies, otherCSRF, "non-admin"); status != http.StatusForbidden || body["error"] != "forbidden" {
		t.Fatal("non-administrator deletion", status, body)
	}
	if status, body := send(versions(admin.user), adminCookies, adminCSRF, "self"); status != http.StatusForbidden || body["error"] != "self_target" || body["self_service"] != "/v1/deletion/request" {
		t.Fatal("self deletion", status, body)
	}
	// A moved version is a conflict; the sole owner of an active organization
	// is refused.
	moved := versions(target.user)
	moved["expected_user_version"] = moved["expected_user_version"].(uint64) + 1
	if status, body := send(moved, adminCookies, adminCSRF, "moved"); status != http.StatusConflict || body["error"] != "conflict" {
		t.Fatal("moved version", status, body)
	}
	if absent {
		// With no organizations declared, nobody is a sole owner.
		if status, body := send(versions(owner.user), adminCookies, adminCSRF, "no-organizations"); status != http.StatusOK || body["status"] != "deletion-pending" {
			t.Fatal("deletion without organizations", status, body)
		}
	} else {
		if status, body := send(versions(owner.user), adminCookies, adminCSRF, "sole-owner"); status != http.StatusConflict || body["error"] != "sole_owner" {
			t.Fatal("sole owner", status, body)
		}
		if disposition, cascades := pending(owner.user); disposition != "idle" || cascades != 0 {
			t.Fatal("refused deletion wrote", disposition, cascades)
		}
		if status, body := send(versions(archivist), adminCookies, adminCSRF, "archived-sole-owner"); status != http.StatusConflict || body["error"] != "sole_owner" {
			t.Fatal("sole owner of an archived organization", status, body)
		}
		if disposition, cascades := pending(archivist); disposition != "idle" || cascades != 0 {
			t.Fatal("refused archived-owner deletion wrote", disposition, cascades)
		}
		// Once the organization's deletion closes, it is a tombstone: its
		// name redacted, its memberships removed and its counts frozen. Its
		// former sole owner is no longer an owner and can be deleted. This
		// graph cannot compose the organization owner beside the password-MFA
		// administrator, so the closure's guard is not installed and this
		// fixture writes the closure's end state directly; go-organization
		// proves the closure writes exactly this state.
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.memberships SET state='removed',version=version+1 WHERE tenant_id=$1 AND organization_id='archived-org'`, otpTenant); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.organizations SET state='deleted',name='deleted',version=version+1 WHERE tenant_id=$1 AND organization_id='archived-org'`, otpTenant); err != nil {
			t.Fatal(err)
		}
		if status, body := send(versions(archivist), adminCookies, adminCSRF, "deleted-organization-owner"); status != http.StatusOK || body["status"] != "deletion-pending" {
			t.Fatal("the former sole owner of a deleted organization was not deletable", status, body)
		}
	}
	if !absent {
		// More active memberships than the check reads is a definite refusal.
		if status, body := send(versions(many), adminCookies, adminCSRF, "unbounded"); status != http.StatusConflict || body["error"] != "ownership_unbounded" {
			t.Fatal("unbounded ownership", status, body)
		}
		// An owner transfer to the heir, uncommitted when the deletion
		// reads, holds it until it commits; the deletion then refuses.
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `UPDATE organization.memberships SET role=CASE WHEN user_id=$2 THEN 'owner' ELSE 'member' END,version=version+1 WHERE tenant_id=$1 AND organization_id='heir-org'`, otpTenant, string(heir)); err != nil {
			t.Fatal(err)
		}
		type answer struct {
			status int
			body   map[string]any
		}
		done := make(chan answer, 1)
		request := versions(heir)
		go func() {
			status, body := send(request, adminCookies, adminCSRF, "during-transfer")
			done <- answer{status, body}
		}()
		select {
		case got := <-done:
			t.Fatal("deletion did not wait for the owner transfer", got)
		case <-time.After(500 * time.Millisecond):
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if got := <-done; got.status != http.StatusConflict || got.body["error"] != "sole_owner" {
			t.Fatal("deletion after the owner transfer", got)
		}
	}

	// The last active platform administrator cannot be deleted, even by
	// another administrator the policy allows.
	policy.deleters[other.user] = true
	if status, body := send(versions(admin.user), otherCookies, otherCSRF, "last-admin"); status != http.StatusConflict || body["error"] != "last_administrator" {
		t.Fatal("last administrator", status, body)
	}
	if disposition, cascades := pending(admin.user); disposition != "idle" || cascades != 0 {
		t.Fatal("refused deletion changed the last administrator", disposition, cascades)
	}

	// The session revoked after the route admitted it is refused inside the Work.
	policy.onDelete = func() {
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE `+config.Session.Native.Execution.Repository.Schema+`.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, otpTenant, other.sessionID); err != nil {
			t.Error(err)
		}
	}
	if status, body := send(versions(target.user), otherCookies, otherCSRF, "revoked-mid-request"); status != http.StatusForbidden || body["error"] != "forbidden" {
		t.Fatal("deletion committed for a session revoked before its Work", status, body)
	}
	if disposition, cascades := pending(target.user); disposition != "idle" || cascades != 0 {
		t.Fatal("refused deletion changed the target", disposition, cascades)
	}

	// The deletion commits: the target's session is refused, the cascade is
	// admitted with every consumer pending, and the same key replays it.
	targetToken, err := session.ParseToken(target.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	targetCredential, err := session.NewCredential(session.CredentialCookie, targetToken)
	if err != nil {
		t.Fatal(err)
	}
	request := versions(target.user)
	status, body := send(request, adminCookies, adminCSRF, "delete-target")
	if status != http.StatusOK || body["status"] != "deletion-pending" || body["generation"] != float64(1) || body["user_version"] != float64(request["expected_user_version"].(uint64)+1) {
		t.Fatal("administrator deletion", status, body, policy.decided)
	}
	if disposition, cascades := pending(target.user); disposition != "deletion-pending" || cascades != 1 {
		t.Fatal("deletion not admitted", disposition, cascades)
	}
	var consumers int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.deletion_consumers WHERE tenant_id=$1 AND cascade_id=$2 AND acknowledgement_digest IS NULL`, otpTenant, body["cascade_id"]).Scan(&consumers); err != nil || consumers != len(identity.DeletionConsumers()) {
		t.Fatal("consumer manifest", consumers, err)
	}
	if observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: targetCredential}); err != nil || observed.Authenticated {
		t.Fatal("deleted user's session survived", err)
	}
	if again, replay := send(request, adminCookies, adminCSRF, "delete-target"); again != http.StatusOK || replay["cascade_id"] != body["cascade_id"] || replay["command_id"] != body["command_id"] {
		t.Fatal("same-key retry did not replay the original deletion", again, replay)
	}
	t.Log("admin user deletion proof complete")
}
