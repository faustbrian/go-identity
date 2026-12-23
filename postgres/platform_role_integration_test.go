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

func (f *platformStatementFixture) createRole(t *testing.T, key string, id authorization.RoleID, name string, statements ...authorization.StatementID) (PlatformRoleCreateResult, error) {
	t.Helper()
	return f.service.CreateRole(f.ctx, PlatformRoleCreateRequest{IdempotencyKey: platformKey(t, key), Actor: platformActor("root"), RoleID: id, Name: name, StatementIDs: statements})
}

func (f *platformStatementFixture) updateRole(t *testing.T, key string, id authorization.RoleID, expected uint64, name string, statements ...authorization.StatementID) (PlatformRoleUpdateResult, error) {
	t.Helper()
	return f.service.UpdateRole(f.ctx, PlatformRoleUpdateRequest{IdempotencyKey: platformKey(t, key), Actor: platformActor("root"), RoleID: id, ExpectedVersion: expected, Name: name, StatementIDs: statements})
}

// twoStatements creates two statements and returns their IDs sorted.
func (f *platformStatementFixture) twoStatements(t *testing.T) (authorization.StatementID, authorization.StatementID) {
	t.Helper()
	a, err := f.create(t, "root", "statement-a", "invoice.read")
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.create(t, "root", "statement-b", "invoice.write")
	if err != nil {
		t.Fatal(err)
	}
	ids := []authorization.StatementID{a.Statement.StatementID, b.Statement.StatementID}
	slices.Sort(ids)
	return ids[0], ids[1]
}

// retire marks a statement retiring in its own revision, as a delete's first
// phase would.
func (f *platformStatementFixture) retire(t *testing.T, id authorization.StatementID) {
	t.Helper()
	snapshot, err := f.catalog.Snapshot(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	advancePlatformRevision(t, f.ctx, tx, int64(snapshot.PolicyVersion)+1)
	if _, err := tx.Exec(f.ctx, `UPDATE identity.platform_statements SET retiring=true WHERE global_authority_id='deployment-a' AND statement_id=$1`, string(id)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestPlatformRoleCreateCommitsAndReplays(t *testing.T) {
	f := newPlatformStatementFixture(t)
	a, b := f.twoStatements(t)
	out, err := f.createRole(t, "reader", "billing.reader", "Billing reader", a)
	if err != nil || out.PolicyVersion != 4 || out.Role.Version != 1 || out.Role.Name != "Billing reader" || !slices.Equal(out.Role.StatementIDs, []authorization.StatementID{a}) || out.Role.Validate() != nil {
		t.Fatal("created role", out, err)
	}
	recomputed, snapshot := f.storedDigest(t)
	if snapshot.RoleCount != 2 || recomputed != snapshot.Digest {
		t.Fatal("role create digest or count", snapshot)
	}
	if again, err := f.createRole(t, "reader", "billing.reader", "Billing reader", a); err != nil || !reflect.DeepEqual(again, out) {
		t.Fatal("same key retry changed the outcome", again, err)
	}
	if _, err := f.createRole(t, "reader", "billing.reader", "Billing reader", a, b); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("same key with other statements executed", err)
	}
	if _, err := f.createRole(t, "again", "billing.reader", "Billing reader"); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("existing role ID created twice", err)
	}
	for name, request := range map[string]PlatformRoleCreateRequest{
		"reserved prefix":   {RoleID: "platform.auditor", Name: "Auditor"},
		"unknown statement": {RoleID: "x", Name: "X", StatementIDs: []authorization.StatementID{"AAAAAAAAAAAAAAAAAAAAAQ"}},
		"unsorted":          {RoleID: "x", Name: "X", StatementIDs: []authorization.StatementID{b, a}},
		"duplicate":         {RoleID: "x", Name: "X", StatementIDs: []authorization.StatementID{a, a}},
		"untrimmed name":    {RoleID: "x", Name: " X"},
		"empty name":        {RoleID: "x"},
		"invalid ID":        {RoleID: "has space", Name: "X"},
	} {
		request.IdempotencyKey, request.Actor = platformKey(t, name), platformActor("root")
		if _, err := f.service.CreateRole(f.ctx, request); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("invalid role admitted", name, err)
		}
	}
	f.retire(t, b)
	if _, err := f.createRole(t, "retiring", "billing.writer", "Billing writer", b); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("role created with a retiring statement", err)
	}
	var bound int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.platform_role_statements WHERE role_id='billing.reader'`).Scan(&bound); err != nil || bound != 1 {
		t.Fatal("role binding", bound, err)
	}
}

func TestPlatformRoleUpdateReportsImpactAndFences(t *testing.T) {
	f := newPlatformStatementFixture(t)
	a, b := f.twoStatements(t)
	if _, err := f.createRole(t, "reader", "billing.reader", "Billing reader", a); err != nil {
		t.Fatal(err)
	}
	// Three direct assignments in two tenants hold the role; one does not.
	for _, holder := range []struct {
		tenant, user, roles string
	}{{"tenant-a", "u1", `["billing.reader"]`}, {"tenant-a", "u2", `["auditor","billing.reader"]`}, {"tenant-b", "u3", `["billing.reader"]`}, {"tenant-b", "u4", `["auditor"]`}} {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, holder.tenant, holder.user); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,$2,$3::jsonb,'[]',now())`, holder.tenant, holder.user, holder.roles); err != nil {
			t.Fatal(err)
		}
	}
	out, err := f.updateRole(t, "swap", "billing.reader", 1, "Billing writer", b)
	want := PlatformRoleImpact{AddedStatements: []authorization.StatementID{b}, RemovedStatements: []authorization.StatementID{a}, Assignments: 3}
	if err != nil || out.Role.Version != 2 || out.Role.Name != "Billing writer" || !slices.Equal(out.Role.StatementIDs, []authorization.StatementID{b}) || !reflect.DeepEqual(out.Impact, want) || out.PolicyVersion != 5 {
		t.Fatal("role update", out, err)
	}
	recomputed, snapshot := f.storedDigest(t)
	if snapshot.PolicyVersion != 5 || recomputed != snapshot.Digest {
		t.Fatal("role update digest", snapshot)
	}
	// A later assignment does not change the replayed impact.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.user_role_assignments SET role_ids='["auditor","billing.reader"]' WHERE user_id='u4'`); err != nil {
		t.Fatal(err)
	}
	if again, err := f.updateRole(t, "swap", "billing.reader", 1, "Billing writer", b); err != nil || !reflect.DeepEqual(again, out) {
		t.Fatal("same key retry changed the outcome", again, err)
	}
	if _, err := f.updateRole(t, "stale", "billing.reader", 1, "X", a); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("stale expected version admitted", err)
	}
	if _, err := f.updateRole(t, "builtin", PlatformAdministratorRoleID, 1, "Mine"); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("built-in role updated", err)
	}
	if _, err := f.updateRole(t, "unknown", "nobody", 1, "Nobody"); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("unknown role accepted", err)
	}
	// The statement update now reports the real role binding.
	stmt, err := f.service.UpdatePermissionStatement(f.ctx, PlatformStatementUpdateRequest{IdempotencyKey: platformKey(t, "narrow-b"), Actor: platformActor("root"), StatementID: b, ExpectedVersion: 1, Replacement: platformBody("invoice.write")})
	if err != nil || !slices.Equal(stmt.AffectedRoles, []authorization.RoleID{"billing.reader"}) {
		t.Fatal("statement update affected roles", stmt, err)
	}
	// A retiring statement may be removed but not added.
	f.retire(t, b)
	if _, err := f.updateRole(t, "add-retiring", "billing.reader", 2, "Both", a, b); err != nil {
		t.Fatal("keeping a held retiring statement refused", err)
	}
	if out, err := f.updateRole(t, "drop-retiring", "billing.reader", 3, "Reader", a); err != nil || !slices.Equal(out.Impact.RemovedStatements, []authorization.StatementID{b}) || out.Impact.Assignments != 4 {
		t.Fatal("removing a retiring statement", out, err)
	}
	if _, err := f.updateRole(t, "readd-retiring", "billing.reader", 4, "Both", a, b); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("adding a retiring statement admitted", err)
	}
}

func TestPlatformRoleUpdateTruncatesLargeImpactAndDeniesReaders(t *testing.T) {
	f := newPlatformStatementFixture(t)
	if _, err := f.service.CreateRole(f.ctx, PlatformRoleCreateRequest{IdempotencyKey: platformKey(t, "denied"), Actor: platformActor("reader"), RoleID: "billing.reader", Name: "Billing reader"}); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("role create by a reader admitted", err)
	}
	if _, err := f.createRole(t, "reader", "billing.reader", "Billing reader"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'tenant-a','u'||g,'active',1 FROM generate_series(1,1001) g`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) SELECT 'tenant-a','u'||g,'["billing.reader"]','[]',now() FROM generate_series(1,1001) g`); err != nil {
		t.Fatal(err)
	}
	out, err := f.updateRole(t, "rename", "billing.reader", 1, "Billing readers")
	if err != nil || out.Impact.Assignments != PlatformRoleImpactLimit || !out.Impact.AssignmentsTruncated || len(out.Impact.AddedStatements) != 0 || len(out.Impact.RemovedStatements) != 0 {
		t.Fatal("large impact", out, err)
	}
	if again, err := f.updateRole(t, "rename", "billing.reader", 1, "Billing readers"); err != nil || !reflect.DeepEqual(again, out) {
		t.Fatal("same key retry changed the truncated impact", again, err)
	}
}
