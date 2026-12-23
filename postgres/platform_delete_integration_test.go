//go:build integration

package postgres

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

func (f *platformStatementFixture) deleteRole(t *testing.T, actor string, id authorization.RoleID, from uint64, replacement authorization.RoleID) (PlatformDeletionResult, error) {
	t.Helper()
	return f.service.DeleteRole(f.ctx, PlatformRoleDeleteRequest{Actor: platformActor(actor), RoleID: id, ExpectedVersion: from, Replacement: replacement})
}

func (f *platformStatementFixture) deleteStatement(t *testing.T, id authorization.StatementID, from uint64, detach bool) (PlatformDeletionResult, error) {
	t.Helper()
	return f.service.DeletePermissionStatement(f.ctx, PlatformStatementDeleteRequest{Actor: platformActor("root"), StatementID: id, ExpectedVersion: from, DetachFromRoles: detach})
}

func (f *platformStatementFixture) checkDigest(t *testing.T) authorization.Revision {
	t.Helper()
	recomputed, snapshot := f.storedDigest(t)
	if recomputed != snapshot.Digest {
		t.Fatal("stored digest differs from storage", snapshot)
	}
	return snapshot.PolicyVersion
}

func (f *platformStatementFixture) holdRole(t *testing.T, tenant, user, roles string) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1) ON CONFLICT DO NOTHING`, tenant, user); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,$2,$3::jsonb,'[]',now()) ON CONFLICT(tenant_id,user_id) DO UPDATE SET role_ids=EXCLUDED.role_ids`, tenant, user, roles); err != nil {
		t.Fatal(err)
	}
}

func TestPlatformRoleDeleteRetiresDrainsAndRemoves(t *testing.T) {
	f := newPlatformStatementFixture(t)
	a, _ := f.twoStatements(t)
	if _, err := f.createRole(t, "reader", "billing.reader", "Billing reader", a); err != nil {
		t.Fatal(err)
	}
	f.holdRole(t, "tenant-a", "u1", `["billing.reader"]`)
	retired, err := f.deleteRole(t, "root", "billing.reader", 1, "")
	if err != nil || retired.Phase != PlatformDeletionRetiring || retired.Holders != 1 || retired.PolicyVersion != 5 || f.checkDigest(t) != 5 {
		t.Fatal("retire", retired, err)
	}
	// A retiring role still grants and still counts as known.
	if err := platformWork(t, f.ctx, f.pool, func(w Work) error {
		known, err := f.catalog.ContainsAssignment(f.ctx, w, 5, []authorization.RoleID{"billing.reader"}, nil)
		if err == nil && !known {
			err = errors.New("retiring role unknown")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other"); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("changed disposition continued", err)
	}
	if _, err := f.deleteRole(t, "reader", "billing.reader", 1, ""); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("unauthorized delete step", err)
	}
	// The drain rewrites the holder through its own command in its tenant,
	// though the platform actor is no user there.
	draining, err := f.deleteRole(t, "root", "billing.reader", 1, "")
	if err != nil || draining.Phase != PlatformDeletionDraining || draining.Rewritten != 1 || draining.Holders != 0 || draining.BlockedTenants != 0 || f.versions(t) != 5 {
		t.Fatal("drain", draining, err)
	}
	var roles, actor, authority string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT a.role_ids::text,x.actor_id,u.authority_version::text FROM identity.user_role_assignments a JOIN identity.user_role_assignment_updates x USING(tenant_id,user_id) JOIN identity.users u USING(tenant_id,user_id) WHERE a.tenant_id='tenant-a' AND a.user_id='u1'`).Scan(&roles, &actor, &authority); err != nil || roles != "[]" || actor != "root" || authority != "2" {
		t.Fatal("holder not rewritten with history and authority advance", roles, actor, authority, err)
	}
	deleted, err := f.deleteRole(t, "root", "billing.reader", 1, "")
	if err != nil || deleted.Phase != PlatformDeletionDeleted || deleted.PolicyVersion != 6 || f.checkDigest(t) != 6 {
		t.Fatal("remove", deleted, err)
	}
	if again, err := f.deleteRole(t, "root", "billing.reader", 1, ""); err != nil || !reflect.DeepEqual(again, deleted) {
		t.Fatal("repeat after delete", again, err)
	}
	var current, bound int
	var name *string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.platform_roles WHERE role_id='billing.reader'),(SELECT count(*) FROM identity.platform_role_statements WHERE role_id='billing.reader'),(SELECT name FROM identity.platform_role_versions WHERE role_id='billing.reader' AND version=3)`).Scan(&current, &bound, &name); err != nil || current != 0 || bound != 0 || name != nil {
		t.Fatal("role not removed to a tombstone", current, bound, name, err)
	}
	if _, err := f.createRole(t, "reuse", "billing.reader", "Billing reader"); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("deleted role ID reused", err)
	}
}

func TestPlatformRoleDeleteRefusals(t *testing.T) {
	f := newPlatformStatementFixture(t)
	for _, id := range []authorization.RoleID{"billing.reader", "billing.other", "billing.old"} {
		if _, err := f.createRole(t, "create-"+string(id), id, "Role"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.deleteRole(t, "root", PlatformAdministratorRoleID, 1, ""); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("built-in role deleted", err)
	}
	if _, err := f.deleteRole(t, "root", "nobody", 1, ""); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("unknown role deleted", err)
	}
	if _, err := f.deleteRole(t, "root", "billing.reader", 2, ""); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("stale expected version admitted", err)
	}
	if _, err := f.deleteRole(t, "root", "billing.reader", 1, "nobody"); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("unknown replacement admitted", err)
	}
	if _, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.reader"); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("self replacement admitted", err)
	}
	if out, err := f.deleteRole(t, "root", "billing.old", 1, ""); err != nil || out.Phase != PlatformDeletionRetiring {
		t.Fatal("retire old", out, err)
	}
	if _, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.old"); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("retiring replacement admitted", err)
	}
	out, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other")
	if err != nil || out.Phase != PlatformDeletionRetiring {
		t.Fatal("retire with replacement", out, err)
	}
	var replacement string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT replacement FROM identity.platform_deletion_starts WHERE item_id='billing.reader'`).Scan(&replacement); err != nil || replacement != "billing.other" {
		t.Fatal("disposition not recorded", replacement, err)
	}
}

func TestPlatformRoleDeleteDrainsWithReplacementAcrossTenants(t *testing.T) {
	f := newPlatformStatementFixture(t)
	for _, id := range []authorization.RoleID{"billing.reader", "billing.other"} {
		if _, err := f.createRole(t, "create-"+string(id), id, "Role"); err != nil {
			t.Fatal(err)
		}
	}
	f.holdRole(t, "tenant-a", "u1", `["billing.reader"]`)
	f.holdRole(t, "tenant-b", "u2", `["auditor","billing.other","billing.reader"]`)
	f.holdRole(t, "tenant-b", "u3", `["auditor"]`)
	if out, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other"); err != nil || out.Phase != PlatformDeletionRetiring || out.Holders != 2 {
		t.Fatal("retire", out, err)
	}
	out, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other")
	if err != nil || out.Phase != PlatformDeletionDraining || out.Rewritten != 2 || out.Holders != 0 {
		t.Fatal("drain with replacement", out, err)
	}
	for user, want := range map[string]string{"u1": `["billing.other"]`, "u2": `["auditor", "billing.other"]`, "u3": `["auditor"]`} {
		var roles string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT role_ids::text FROM identity.user_role_assignments WHERE user_id=$1`, user).Scan(&roles); err != nil || roles != want {
			t.Fatal("replacement", user, roles, err)
		}
	}
	if out, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other"); err != nil || out.Phase != PlatformDeletionDeleted {
		t.Fatal("remove after drain", out, err)
	}
	var updates int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.user_role_assignment_updates`).Scan(&updates); err != nil || updates != 2 {
		t.Fatal("one update row per rewritten holder", updates, err)
	}
}

func TestPlatformStatementDeleteDetachesFromRoles(t *testing.T) {
	f := newPlatformStatementFixture(t)
	a, b := f.twoStatements(t)
	if _, err := f.createRole(t, "reader", "billing.reader", "Billing reader", a, b); err != nil {
		t.Fatal(err)
	}
	// Without the role disposition a bound statement is retired but never
	// removed.
	if out, err := f.deleteStatement(t, a, 1, false); err != nil || out.Phase != PlatformDeletionRetiring {
		t.Fatal("retire bound statement", out, err)
	}
	if _, err := f.deleteStatement(t, a, 1, false); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("bound statement removed without a role disposition", err)
	}
	if _, err := f.deleteStatement(t, a, 1, true); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("disposition changed after the start", err)
	}
	retired, err := f.deleteStatement(t, b, 1, true)
	if err != nil || retired.Phase != PlatformDeletionRetiring {
		t.Fatal("retire with detach", retired, err)
	}
	deleted, err := f.deleteStatement(t, b, 1, true)
	if err != nil || deleted.Phase != PlatformDeletionDeleted || f.checkDigest(t) != deleted.PolicyVersion || !slices.Equal(deleted.DetachedRoles, []authorization.RoleID{"billing.reader"}) {
		t.Fatal("remove with detach", deleted, err)
	}
	if again, err := f.deleteStatement(t, b, 1, true); err != nil || !reflect.DeepEqual(again, deleted) {
		t.Fatal("repeat after detach delete", again, err)
	}
	var version int64
	var statements string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.version,v.statement_ids::text FROM identity.platform_roles r JOIN identity.platform_role_versions v USING(global_authority_id,role_id,version) WHERE r.role_id='billing.reader'`).Scan(&version, &statements); err != nil || version != 2 || statements != `["`+string(a)+`"]` {
		t.Fatal("role not detached to a new version", version, statements, err)
	}
	var body []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT body FROM identity.platform_statement_versions WHERE statement_id=$1 AND version=3`, string(b)).Scan(&body); err != nil || body != nil {
		t.Fatal("statement tombstone", body, err)
	}
	// A statement held directly by an assignment drains first.
	f.holdRole(t, "tenant-a", "u1", `[]`)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.user_role_assignments SET statement_ids=jsonb_build_array($1::text) WHERE user_id='u1'`, string(a)); err != nil {
		t.Fatal(err)
	}
	c, err := f.create(t, "root", "statement-c", "invoice.void")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.user_role_assignments SET statement_ids=jsonb_build_array($1::text) WHERE user_id='u1'`, string(c.Statement.StatementID)); err != nil {
		t.Fatal(err)
	}
	if out, err := f.deleteStatement(t, c.Statement.StatementID, 1, false); err != nil || out.Phase != PlatformDeletionRetiring || out.Holders != 1 {
		t.Fatal("retire held statement", out, err)
	}
	if out, err := f.deleteStatement(t, c.Statement.StatementID, 1, false); err != nil || out.Phase != PlatformDeletionDraining || out.Rewritten != 1 || out.Holders != 0 {
		t.Fatal("held statement drain", out, err)
	}
	if out, err := f.deleteStatement(t, c.Statement.StatementID, 1, false); err != nil || out.Phase != PlatformDeletionDeleted {
		t.Fatal("held statement removed after drain", out, err)
	}
	if roles, err := f.service.rolesBindingAt(f.ctx, a, f.checkDigest(t)); err != nil || !slices.Equal(roles, []authorization.RoleID{"billing.reader"}) {
		t.Fatal("remaining binding", roles, err)
	}
}

func TestPlatformDrainBlocksAndRefusesWithoutAuthority(t *testing.T) {
	f := newPlatformStatementFixture(t)
	for _, id := range []authorization.RoleID{"billing.reader", "billing.other"} {
		if _, err := f.createRole(t, "create-"+string(id), id, "Role"); err != nil {
			t.Fatal(err)
		}
	}
	f.holdRole(t, "tenant-a", "u1", `["billing.reader"]`)
	f.holdRole(t, "tenant-b", "u2", `["billing.reader"]`)
	if _, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other"); err != nil {
		t.Fatal(err)
	}
	// Without a recorded deletion of this item the drain operation refuses:
	// it is never a general role set.
	p := &platformPhase{service: f.service, action: platformRoleDeleteAction, actorSubject: platformActor("root"), record: "billing.other"}
	if err := f.service.authorize(f.ctx, p, ""); err != nil {
		t.Fatal(err)
	}
	f.holdRole(t, "tenant-a", "u9", `["billing.other"]`)
	forged := platformDeletion{kind: "role", action: platformRoleDeleteAction, id: "billing.other", from: 1}
	if err := f.service.drainUser(f.ctx, p, forged, "AQEBAQEBAQEBAQEBAQEBAQ", "tenant-a", "u9"); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("drain without a deletion admitted", err)
	}
	var held string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT role_ids::text FROM identity.user_role_assignments WHERE user_id='u9'`).Scan(&held); err != nil || held != `["billing.other"]` {
		t.Fatal("forged drain rewrote a user", held, err)
	}
	// The replacement started retiring after the delete began: every holder
	// is blocked, reported per tenant, and nothing is rewritten.
	if out, err := f.deleteRole(t, "root", "billing.other", 1, ""); err != nil || out.Phase != PlatformDeletionRetiring {
		t.Fatal("retire replacement", out, err)
	}
	out, err := f.deleteRole(t, "root", "billing.reader", 1, "billing.other")
	if err != nil || out.Phase != PlatformDeletionDraining || out.Rewritten != 0 || out.BlockedTenants != 2 || out.Holders != 2 {
		t.Fatal("blocked drain", out, err)
	}
}

// TestPlatformRoleDeleteFinishesAfterDetach retires a role, then deletes one
// of its statements with detach, which gives the retiring role a new version.
// The role delete still finishes, with its tombstone after that version.
func TestPlatformRoleDeleteFinishesAfterDetach(t *testing.T) {
	f := newPlatformStatementFixture(t)
	a, b := f.twoStatements(t)
	if _, err := f.createRole(t, "reader", "billing.reader", "Billing reader", a, b); err != nil {
		t.Fatal(err)
	}
	if out, err := f.deleteRole(t, "root", "billing.reader", 1, ""); err != nil || out.Phase != PlatformDeletionRetiring {
		t.Fatal("retire role", out, err)
	}
	if _, err := f.deleteStatement(t, a, 1, true); err != nil {
		t.Fatal("retire statement", err)
	}
	detached, err := f.deleteStatement(t, a, 1, true)
	if err != nil || detached.Phase != PlatformDeletionDeleted || !slices.Equal(detached.DetachedRoles, []authorization.RoleID{"billing.reader"}) {
		t.Fatal("detach delete", detached, err)
	}
	var version int64
	var retiring bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version,retiring FROM identity.platform_roles WHERE role_id='billing.reader'`).Scan(&version, &retiring); err != nil || version != 3 || !retiring {
		t.Fatal("detach did not keep the role retiring at a new version", version, retiring, err)
	}
	deleted, err := f.deleteRole(t, "root", "billing.reader", 1, "")
	if err != nil || deleted.Phase != PlatformDeletionDeleted || f.checkDigest(t) != deleted.PolicyVersion {
		t.Fatal("role delete after detach", deleted, err)
	}
	var tombstone int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT max(version) FROM identity.platform_role_versions WHERE role_id='billing.reader' AND name IS NULL`).Scan(&tombstone); err != nil || tombstone != 4 {
		t.Fatal("tombstone version", tombstone, err)
	}
}
