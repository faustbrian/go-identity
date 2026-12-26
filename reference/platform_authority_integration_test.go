//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	platformhttp "github.com/faustbrian/go-identity/http/platform"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// proveReferencePlatformAuthorityHTTP drives the platform catalog routes
// over HTTPS with a genuine control-plane administrator: statement and role
// journeys, the closed refusals, and two-phase deletes, each command
// rechecking the session and the actor's authority inside its Work.
func proveReferencePlatformAuthorityHTTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, config reference.StoreConfiguration, policy *referenceAdminAuthorizationPolicy, transport *http.Client, base, origin string, adminCookies []*http.Cookie, adminCSRF string, deniedCookies []*http.Cookie, deniedCSRF string, holder identity.UserID) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	admin := organizationHumanFromSession(t, ctx, sessions, adminCookies, adminCSRF)
	policy.platformAdmin = admin.user
	post := func(host, path string, body any, cookies []*http.Cookie, csrf, key string) (int, map[string]any) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			request.Host = host
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("X-CSRF-Token", csrf)
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("platform HTTPS transport unavailable", err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 65537))
		_ = response.Body.Close()
		if readErr != nil || len(data) > 65536 || response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("platform response violated bounded credential-free custody")
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal("platform response is not JSON", response.StatusCode, string(data))
		}
		return response.StatusCode, out
	}
	call := func(path string, body any, key string) (int, map[string]any) {
		t.Helper()
		return post("", path, body, adminCookies, adminCSRF, key)
	}
	statement := func(action string) map[string]any {
		return map[string]any{"resource_type": "document", "action": action, "conditions": []any{}}
	}
	text := func(m map[string]any, keys ...string) string {
		t.Helper()
		var v any = m
		for _, k := range keys {
			next, ok := v.(map[string]any)
			if !ok {
				t.Fatal("platform response missing", keys, m)
			}
			v = next[k]
		}
		s, _ := v.(string)
		return s
	}
	number := func(m map[string]any, keys ...string) uint64 {
		t.Helper()
		var v any = m
		for _, k := range keys {
			next, ok := v.(map[string]any)
			if !ok {
				t.Fatal("platform response missing", keys, m)
			}
			v = next[k]
		}
		n, _ := v.(float64)
		return uint64(n)
	}
	roleIDs := func(user identity.UserID) string {
		t.Helper()
		var roles string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE((SELECT role_ids::text FROM identity.user_role_assignments WHERE tenant_id=$1 AND user_id=$2),'[]')`, otpTenant, string(user)).Scan(&roles); err != nil {
			t.Fatal(err)
		}
		return roles
	}
	hold := func(user identity.UserID, roles string) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,$2,$3::jsonb,'[]',now()) ON CONFLICT(tenant_id,user_id) DO UPDATE SET role_ids=EXCLUDED.role_ids`, otpTenant, string(user), roles); err != nil {
			t.Fatal(err)
		}
	}

	// Statement journey: create, same-key replay, update; a stale version
	// is a 409 conflict and changes nothing.
	status, created := call("/v1/platform/permission-statement/create", map[string]any{"statement": statement("document.write")}, "statement-create")
	statementID := text(created, "statement", "statement_id")
	if status != http.StatusOK || statementID == "" || number(created, "statement", "version") != 1 || number(created, "policy_version") < 2 {
		t.Fatal("platform statement create", status, created)
	}
	if again, replay := call("/v1/platform/permission-statement/create", map[string]any{"statement": statement("document.write")}, "statement-create"); again != http.StatusOK || text(replay, "statement", "statement_id") != statementID || number(replay, "policy_version") != number(created, "policy_version") {
		t.Fatal("same-key statement create did not replay", again, replay)
	}
	status, updated := call("/v1/platform/permission-statement/update", map[string]any{"statement_id": statementID, "expected_version": 1, "statement": statement("document.edit")}, "statement-update")
	if status != http.StatusOK || number(updated, "statement", "version") != 2 || text(updated, "statement", "action") != "document.edit" {
		t.Fatal("platform statement update", status, updated)
	}
	if status, body := call("/v1/platform/permission-statement/update", map[string]any{"statement_id": statementID, "expected_version": 1, "statement": statement("document.erase")}, "statement-stale"); status != http.StatusConflict || body["error"] != "conflict" && body["error"] != "catalog_moved" {
		t.Fatal("stale statement update not a 409", status, body)
	}

	// Role journey: create, then update with its impact.
	status, role := call("/v1/platform/role/create", map[string]any{"role_id": "reference.editor", "name": "Editor", "statement_ids": []string{statementID}}, "role-create")
	if status != http.StatusOK || text(role, "role", "role_id") != "reference.editor" || number(role, "role", "version") != 1 {
		t.Fatal("platform role create", status, role)
	}
	status, role = call("/v1/platform/role/update", map[string]any{"role_id": "reference.editor", "expected_version": 1, "name": "Document editor", "statement_ids": []string{statementID}}, "role-update")
	if status != http.StatusOK || number(role, "role", "version") != 2 || text(role, "role", "name") != "Document editor" {
		t.Fatal("platform role update", status, role)
	}
	if status, body := call("/v1/platform/role/update", map[string]any{"role_id": "reference.editor", "expected_version": 1, "name": "Stale", "statement_ids": []string{}}, "role-stale"); status != http.StatusConflict {
		t.Fatal("stale role update not a 409", status, body)
	}

	// A control-plane administrator the platform policy denies is refused;
	// the built-in administrator role is immutable even for the
	// administrator.
	if status, body := post("", "/v1/platform/role/create", map[string]any{"role_id": "reference.denied", "name": "Denied", "statement_ids": []string{}}, deniedCookies, deniedCSRF, "denied"); status != http.StatusForbidden || body["error"] != "forbidden" {
		t.Fatal("policy-denied platform change not a 403", status, body)
	}
	builtin := string(kernel.PlatformAdministratorRoleID)
	if status, body := call("/v1/platform/role/update", map[string]any{"role_id": builtin, "expected_version": 1, "name": "Renamed", "statement_ids": []string{}}, "builtin-update"); status != http.StatusForbidden {
		t.Fatal("built-in role updated", status, body)
	}
	if status, body := call("/v1/platform/role/delete", map[string]any{"role_id": builtin, "expected_version": 1, "replacement_role_id": ""}, ""); status != http.StatusForbidden {
		t.Fatal("built-in role deleted", status, body)
	}

	// A host that is not the control plane's is misdirected before any owner
	// runs. Reference composes one tenant, so the host is unmapped; the
	// http/platform unit tests cover a mapped second tenant.
	if status, body := post("platform-other-tenant.example", "/v1/platform/role/create", map[string]any{"role_id": "reference.misdirected", "name": "Misdirected", "statement_ids": []string{}}, adminCookies, adminCSRF, "misdirected"); status != http.StatusMisdirectedRequest || body["error"] != "misdirected_request" {
		t.Fatal("other-tenant host reached the platform routes", status, body)
	}

	// Role delete: retire, drain the holder, remove; a repeat after the
	// delete reports deleted again.
	hold(holder, `["reference.editor"]`)
	del := map[string]any{"role_id": "reference.editor", "expected_version": 2, "replacement_role_id": ""}
	if status, body := call("/v1/platform/role/delete", del, ""); status != http.StatusOK || body["phase"] != "retiring" || number(body, "holders") != 1 {
		t.Fatal("role delete did not retire", status, body)
	}
	if status, body := call("/v1/platform/role/delete", del, ""); status != http.StatusOK || body["phase"] != "draining" || number(body, "rewritten") != 1 || number(body, "holders") != 0 || body["drain_block"] != "none" || roleIDs(holder) != "[]" {
		t.Fatal("role delete did not drain the holder", status, body, roleIDs(holder))
	}
	status, deleted := call("/v1/platform/role/delete", del, "")
	if status != http.StatusOK || deleted["phase"] != "deleted" {
		t.Fatal("role delete did not remove", status, deleted)
	}
	if status, again := call("/v1/platform/role/delete", del, ""); status != http.StatusOK || again["phase"] != "deleted" || again["policy_version"] != deleted["policy_version"] {
		t.Fatal("repeat after delete", status, again)
	}

	// A demoted administrator cannot continue a delete drain: every step
	// decides the actor's authority again. Restoring it lets the drain go on.
	if status, body := call("/v1/platform/role/create", map[string]any{"role_id": "reference.reviewer", "name": "Reviewer", "statement_ids": []string{statementID}}, "reviewer-create"); status != http.StatusOK {
		t.Fatal("platform role create", status, body)
	}
	hold(holder, `["reference.reviewer"]`)
	review := map[string]any{"role_id": "reference.reviewer", "expected_version": 1, "replacement_role_id": ""}
	if status, body := call("/v1/platform/role/delete", review, ""); status != http.StatusOK || body["phase"] != "retiring" {
		t.Fatal("reviewer delete did not retire", status, body)
	}
	policy.platformAdmin = ""
	if status, body := call("/v1/platform/role/delete", review, ""); status != http.StatusForbidden || body["error"] != "forbidden" || roleIDs(holder) != `["reference.reviewer"]` {
		t.Fatal("demoted administrator continued a delete drain", status, body, roleIDs(holder))
	}
	policy.platformAdmin = admin.user
	if status, body := call("/v1/platform/role/delete", review, ""); status != http.StatusOK || body["phase"] != "draining" || roleIDs(holder) != "[]" {
		t.Fatal("restored administrator could not continue the drain", status, body)
	}

	// Statement delete over HTTPS. A stale version is a 409 that starts
	// nothing. A statement a role still binds retires, but without a role
	// disposition it is never removed, and the disposition cannot change
	// mid-delete. With detach_from_roles it retires, then is removed and
	// detached from the binding role. A repeat reports the same outcome.
	statementCreate := func(action, key string) string {
		t.Helper()
		status, body := call("/v1/platform/permission-statement/create", map[string]any{"statement": statement(action)}, key)
		id := text(body, "statement", "statement_id")
		if status != http.StatusOK || id == "" {
			t.Fatal("platform statement create", status, body)
		}
		return id
	}
	started := func(id string) int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.platform_deletion_starts WHERE kind='statement' AND item_id=$1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	kept := statementCreate("document.read", "statement-kept")
	dropped := statementCreate("document.share", "statement-dropped")
	// A role's statement IDs are a bytewise sorted set. The client sends them
	// deliberately out of order; the HTTP layer sorts them and the role keeps
	// the sorted set. Repeating one is refused.
	sorted := []string{kept, dropped}
	slices.Sort(sorted)
	if status, body := call("/v1/platform/role/create", map[string]any{"role_id": "reference.binder", "name": "Binder", "statement_ids": []string{sorted[0], sorted[1], sorted[0]}}, "binder-repeat"); status != http.StatusBadRequest || body["error"] != "invalid_request" || body["field"] != "statement_ids" {
		t.Fatal("a repeated statement ID was not refused", status, body)
	}
	status, binder := call("/v1/platform/role/create", map[string]any{"role_id": "reference.binder", "name": "Binder", "statement_ids": []string{sorted[1], sorted[0]}}, "binder-create")
	stored, _ := binder["role"].(map[string]any)["statement_ids"].([]any)
	if status != http.StatusOK || len(stored) != 2 || stored[0] != sorted[0] || stored[1] != sorted[1] {
		t.Fatal("unsorted statement IDs were not accepted and stored sorted", status, binder)
	}
	// The request-key fingerprint covers the canonical request: the same key
	// with the IDs permuted replays the original result instead of conflicting.
	replayStatus, replay := call("/v1/platform/role/create", map[string]any{"role_id": "reference.binder", "name": "Binder", "statement_ids": []string{sorted[0], sorted[1]}}, "binder-create")
	if replayStatus != http.StatusOK || replay["policy_version"] != binder["policy_version"] || text(replay, "role", "role_id") != "reference.binder" || number(replay, "role", "version") != 1 {
		t.Fatal("same-key create with permuted statement IDs did not replay", replayStatus, replay)
	}
	var persisted string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT statement_ids::text FROM identity.platform_role_versions WHERE role_id='reference.binder' AND version=1`).Scan(&persisted); err != nil || persisted != `["`+sorted[0]+`", "`+sorted[1]+`"]` {
		t.Fatal("the persisted role does not keep the sorted set", persisted, err)
	}
	if status, body := call("/v1/platform/permission-statement/delete", map[string]any{"statement_id": dropped, "expected_version": 2, "detach_from_roles": true}, ""); status != http.StatusConflict || body["error"] != "conflict" || started(dropped) != 0 {
		t.Fatal("stale statement delete was not a 409 that starts nothing", status, body, started(dropped))
	}
	bound := map[string]any{"statement_id": kept, "expected_version": 1, "detach_from_roles": false}
	if status, body := call("/v1/platform/permission-statement/delete", bound, ""); status != http.StatusOK || body["phase"] != "retiring" {
		t.Fatal("bound statement did not retire", status, body)
	}
	retiring := func(id string) bool {
		t.Helper()
		var state bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT retiring FROM identity.platform_statements WHERE statement_id=$1`, id).Scan(&state); err != nil {
			t.Fatal("statement no longer exists", id, err)
		}
		return state
	}
	if status, body := call("/v1/platform/permission-statement/delete", bound, ""); status != http.StatusConflict || body["error"] != "conflict" || !retiring(kept) {
		t.Fatal("bound statement removed without a role disposition", status, body)
	}
	if status, body := call("/v1/platform/permission-statement/delete", map[string]any{"statement_id": kept, "expected_version": 1, "detach_from_roles": true}, ""); status != http.StatusConflict || body["error"] != "conflict" || !retiring(kept) {
		t.Fatal("statement delete changed its role disposition mid-delete", status, body)
	}
	detach := map[string]any{"statement_id": dropped, "expected_version": 1, "detach_from_roles": true}
	if status, body := call("/v1/platform/permission-statement/delete", detach, ""); status != http.StatusOK || body["phase"] != "retiring" {
		t.Fatal("detaching statement delete did not retire", status, body)
	}
	status, removed := call("/v1/platform/permission-statement/delete", detach, "")
	if detached, _ := removed["detached_roles"].([]any); status != http.StatusOK || removed["phase"] != "deleted" || len(detached) != 1 || detached[0] != "reference.binder" {
		t.Fatal("statement delete did not remove and detach", status, removed)
	}
	var binderVersion int
	var binderStatements string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT r.version,v.statement_ids::text FROM identity.platform_roles r JOIN identity.platform_role_versions v USING(global_authority_id,role_id,version) WHERE r.role_id='reference.binder'`).Scan(&binderVersion, &binderStatements); err != nil || binderVersion != 2 || binderStatements != `["`+kept+`"]` {
		t.Fatal("binding role was not detached to a new version", binderVersion, binderStatements, err)
	}
	if status, again := call("/v1/platform/permission-statement/delete", detach, ""); status != http.StatusOK || !reflect.DeepEqual(again, removed) {
		t.Fatal("repeat after statement delete", status, again, removed)
	}

	// An admission prepared for one request cannot execute another: the
	// in-Work recheck compares the bound intent and refuses.
	owner, prepared, csrfKey, err := reference.PlatformOwnerForTest(features)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(adminCookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	caller, err := prepared.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !caller.Authenticated {
		t.Fatal("administrator session unavailable for preparation", err)
	}
	key, err := authorization.NewIdempotencyKey([]byte("platform-intent-swap"))
	if err != nil {
		t.Fatal(err)
	}
	actor := authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(admin.user)}
	asked := platformhttp.RoleCreate{Actor: actor, IdempotencyKey: key, RoleID: "reference.asked", Name: "Asked", StatementIDs: []authorization.StatementID{}}
	intent, err := platformhttp.RequestIntent(otpTenant, asked)
	if err != nil {
		t.Fatal(err)
	}
	csrfToken, err := session.ParseCSRFToken(adminCSRF)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := prepared.PreparePlatformAdmin(caller, otpTenant, intent, csrfToken, csrfKey, session.PlatformAdminMaximumAge)
	if err != nil {
		t.Fatal("platform admission not prepared", err)
	}
	swapped := asked
	swapped.RoleID = "reference.swapped"
	if _, err := owner.CreateRole(ctx, swapped, admission); !errors.Is(err, platformhttp.ErrSessionRefused) && !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("a request other than the prepared one executed", err)
	}
	// An admission prepared by this administrator for a request naming
	// another actor matches that request's intent but not its actor: the
	// in-Work recheck refuses it too.
	foreign := asked
	foreign.Actor = authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(holder)}
	foreign.RoleID = "reference.foreign-actor"
	foreignIntent, err := platformhttp.RequestIntent(otpTenant, foreign)
	if err != nil {
		t.Fatal(err)
	}
	foreignAdmission, err := prepared.PreparePlatformAdmin(caller, otpTenant, foreignIntent, csrfToken, csrfKey, session.PlatformAdminMaximumAge)
	if err != nil {
		t.Fatal("platform admission not prepared", err)
	}
	// The policy allows the named actor, so only the recheck can refuse.
	policy.platformAdmin = holder
	_, err = owner.CreateRole(ctx, foreign, foreignAdmission)
	policy.platformAdmin = admin.user
	if !errors.Is(err, platformhttp.ErrSessionRefused) && !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an admission executed a request naming another actor", err)
	}
	var swappedRoles int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.platform_roles WHERE role_id IN ('reference.swapped','reference.foreign-actor')`).Scan(&swappedRoles); err != nil || swappedRoles != 0 {
		t.Fatal("refused intent swap created its role", swappedRoles, err)
	}

	// The administrator's session is revoked after the route prepared its
	// admission and before the Work: the in-Work recheck refuses.
	policy.onPlatformDecide = func() {
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE `+config.Session.Native.Execution.Repository.Schema+`.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, otpTenant, admin.sessionID); err != nil {
			t.Error(err)
		}
	}
	if status, body := call("/v1/platform/role/create", map[string]any{"role_id": "reference.revoked", "name": "Revoked", "statement_ids": []string{}}, "revoked-mid-request"); status != http.StatusForbidden || body["error"] != "forbidden" {
		t.Fatal("platform change committed for a session revoked before its Work", status, body)
	}
	var revokedRoles int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.platform_roles WHERE role_id='reference.revoked'`).Scan(&revokedRoles); err != nil || revokedRoles != 0 {
		t.Fatal("refused platform change created its role", revokedRoles, err)
	}
}
