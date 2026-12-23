//go:build integration

package postgres

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

const adminRoleTenant = identity.TenantID("tenant-a")

// adminRolePolicy allows the role-set action for listed actors, and the
// separate self-target resource only for listed self actors.
type adminRolePolicy struct {
	admins, self map[authorization.SubjectID]bool
	calls        int
}

func (p *adminRolePolicy) Decide(_ context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	p.calls++
	allow := d.Request.Action == authorization.Action(adminUserRoleSetAction) && d.Request.Tenant == authorization.TenantID(adminRoleTenant)
	switch d.Request.Resource.Type {
	case adminUserRoleSetSubject:
		allow = allow && p.admins[d.Request.Subject.ID]
	case adminSelfTargetResource:
		allow = allow && p.self[d.Request.Subject.ID] && d.Request.Resource.ID == authorization.ResourceID(d.Request.Subject.ID)
	default:
		allow = false
	}
	outcome := authorization.Deny
	if allow {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
}

type adminReceiptPolicy struct{}

func (adminReceiptPolicy) Decide(_ context.Context, d authzv3.DecisionContext) (authzv3.Decision, error) {
	if d.Request.Action == authzv3.Action(adminUserRoleSetAction) && d.Request.Resource.Type == adminUserRoleSetSubject {
		return authzv3.Decision{Outcome: authzv3.Allow, Revision: d.PolicyRevision}, nil
	}
	return authzv3.Decision{Outcome: authzv3.Deny, Revision: d.PolicyRevision}, nil
}

// adminRoleCatalog reports a movable current revision. inWork runs once
// inside the role set's Work, standing in for a catalog deletion sharing it.
type adminRoleCatalog struct {
	current    authorization.Revision
	conflict   bool
	roles      []authorization.RoleID
	statements []authorization.StatementID
	revisions  []authorization.Revision
	inWork     func(context.Context, Work)
}

func (c *adminRoleCatalog) CurrentRevision(context.Context) (authorization.Revision, error) {
	return c.current, nil
}

func (c *adminRoleCatalog) ContainsAssignment(ctx context.Context, w Work, revision authorization.Revision, roles []authorization.RoleID, statements []authorization.StatementID) (bool, error) {
	// The check reads through the role set's own transaction.
	rows, err := w.Query(ctx, `SELECT 1`)
	if err != nil {
		return false, err
	}
	rows.Close()
	c.revisions = append(c.revisions, revision)
	if hook := c.inWork; hook != nil {
		c.inWork = nil
		hook(ctx, w)
	}
	if c.conflict || revision != c.current {
		return false, authorization.ErrRevisionConflict
	}
	return adminHolds(c.roles, roles) && adminHolds(c.statements, statements), nil
}

type adminRoleFixture struct {
	ctx     context.Context
	pool    *database.Pool
	service *AdminRoleService
	policy  *adminRolePolicy
	catalog *adminRoleCatalog
}

func newAdminRoleFixture(t *testing.T) *adminRoleFixture {
	t.Helper()
	ctx, pool, repository := anonymousKernelDatabase(t)
	history, err := (AdminRoleAssignmentMigrationSource{Base: AnonymousDisposalMigrationSource{Base: AnonymousIdentityMigrationSource{Base: IdentifierNormalizationMigrationSource{Base: IdentifierMutationMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}, Version: 13}, Version: 14}, Version: 15}, Version: 16}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("admin role assignment migration", err)
	}
	for _, user := range []string{"admin", "target", "suspended"} {
		status := "active"
		if user == "suspended" {
			status = "suspended"
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,$3,1)`, string(adminRoleTenant), user, status); err != nil {
			t.Fatal(err)
		}
	}
	// The administrator holds reader and auditor roles and the read statement.
	for _, user := range []string{"admin", "suspended"} {
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,$2,'["auditor","reader"]','["AQEBAQEBAQEBAQEBAQEBAQ"]',now())`, string(adminRoleTenant), user); err != nil {
			t.Fatal(err)
		}
	}
	policy := &adminRolePolicy{admins: map[authorization.SubjectID]bool{"admin": true, "suspended": true}, self: map[authorization.SubjectID]bool{}}
	// Receipt reads are allowed for the actor that issued the command.
	receipts := CommandQueryPolicy{Authorization: adminReceiptPolicy{}, Clock: clock.System{}, PolicyVersion: 9}
	auditing := &anonymousCreationAuditPhase{}
	outbox := &recoveryLifecyclePhase{}
	catalog := &adminRoleCatalog{current: 9, roles: []authorization.RoleID{"auditor", "owner-role", "reader"}, statements: []authorization.StatementID{stmtRead, stmtWrite}}
	service, err := NewAdminRoleService(pool, repository, adminRoleTenant, AdminRoleServiceConfig{
		Coordinator: CoordinatorConfig{MaximumDuration: 5 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &receipts, AdmissionPolicy: &receipts},
		Audit:       auditing, Lifecycle: outbox, Policy: policy,
		Catalog:  catalog,
		PolicyID: "identity-admin", AuditRetentionVersion: 1, KeyAuthority: [32]byte{7}, Clock: clock.System{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &adminRoleFixture{ctx: ctx, pool: pool, service: service, policy: policy, catalog: catalog}
}

func adminRoleRequest(t *testing.T, actor, target, key string, version uint64, roles []authorization.RoleID, statements []authorization.StatementID) authorization.AdminUserRoleSetRequest {
	t.Helper()
	k, err := authorization.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return authorization.AdminUserRoleSetRequest{Actor: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)}, Target: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target)}, RoleIDs: roles, PermissionIDs: statements, ExpectedVersion: version, IdempotencyKey: k}
}

func (f *adminRoleFixture) state(t *testing.T, user string) (uint64, adminAssignment, int) {
	t.Helper()
	version, _, value, err := f.service.readAssignment(f.ctx, identity.UserID(user))
	if err != nil {
		t.Fatal(err)
	}
	var updates int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.user_role_assignment_updates WHERE user_id=$1`, user).Scan(&updates); err != nil {
		t.Fatal(err)
	}
	return version, value, updates
}

func adminRoleKind(err error) authorization.AdminUserRoleSetErrorKind {
	var failure *authorization.AdminUserRoleSetError
	if errors.As(err, &failure) {
		return failure.Kind()
	}
	return 0
}

func TestAdminUserRoleSetCommitsAssignmentAndAdvancesAuthority(t *testing.T) {
	f := newAdminRoleFixture(t)
	r := adminRoleRequest(t, "admin", "target", "assign-reader", 1, []authorization.RoleID{"reader"}, []authorization.StatementID{stmtRead})
	out, err := f.service.AdminUserRoleSet(f.ctx, r)
	if err != nil || out.Decision.Outcome != authorization.Allow || out.AuthorityVersion != 2 || out.Projection.Revision != 2 || !slices.Equal(out.Projection.Roles, []string{"reader"}) || !slices.Equal(out.Projection.StatementIDs, []authorization.StatementID{stmtRead}) || out.Validate(r) != nil {
		t.Fatal("committed role set", out, err)
	}
	version, value, updates := f.state(t, "target")
	if version != 2 || !slices.Equal(value.roles, []authorization.RoleID{"reader"}) || updates != 1 {
		t.Fatal("assignment or user authority epoch not committed", version, value, updates)
	}
	if again, err := f.service.AdminUserRoleSet(f.ctx, r); err != nil || !reflect.DeepEqual(again, out) {
		t.Fatal("same key retry changed the outcome", err)
	}
	other := adminRoleRequest(t, "admin", "target", "assign-reader", 1, []authorization.RoleID{"auditor"}, nil)
	if _, err := f.service.AdminUserRoleSet(f.ctx, other); adminRoleKind(err) != authorization.AdminUserRoleSetConflict {
		t.Fatal("same key with another set executed", err)
	}
	stale := adminRoleRequest(t, "admin", "target", "stale", 1, []authorization.RoleID{"auditor"}, nil)
	if _, err := f.service.AdminUserRoleSet(f.ctx, stale); adminRoleKind(err) != authorization.AdminUserRoleSetConflict {
		t.Fatal("stale expected version admitted", err)
	}
	clear := adminRoleRequest(t, "admin", "target", "clear", 2, nil, nil)
	if out, err := f.service.AdminUserRoleSet(f.ctx, clear); err != nil || out.AuthorityVersion != 3 || len(out.Projection.Roles) != 0 {
		t.Fatal("clearing role set", err)
	}
	if version, value, updates := f.state(t, "target"); version != 3 || len(value.roles) != 0 || len(value.statements) != 0 || updates != 2 {
		t.Fatal("cleared assignment", version, value, updates)
	}
}

func TestAdminUserRoleSetDeniesEscalationAndUnauthorizedActors(t *testing.T) {
	for _, tc := range []struct {
		name, actor, target string
		roles               []authorization.RoleID
		statements          []authorization.StatementID
		self                bool
		seed                string
	}{
		{name: "grant-unheld-role", actor: "admin", target: "target", roles: []authorization.RoleID{"owner-role"}},
		{name: "grant-unheld-statement", actor: "admin", target: "target", statements: []authorization.StatementID{stmtWrite}},
		{name: "remove-unheld-role", actor: "admin", target: "target", seed: `["owner-role"]`},
		{name: "self-without-self-allow", actor: "admin", target: "admin", roles: []authorization.RoleID{"auditor", "reader"}, statements: []authorization.StatementID{stmtRead}},
		{name: "self-grant-unheld", actor: "admin", target: "admin", roles: []authorization.RoleID{"auditor", "owner-role", "reader"}, statements: []authorization.StatementID{stmtRead}, self: true},
		{name: "not-an-admin", actor: "target", target: "admin", roles: []authorization.RoleID{"reader"}},
		{name: "suspended-actor", actor: "suspended", target: "target", roles: []authorization.RoleID{"reader"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdminRoleFixture(t)
			if tc.self {
				f.policy.self[authorization.SubjectID(tc.actor)] = true
			}
			if tc.seed != "" {
				if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,$2,$3::jsonb,'[]',now())`, string(adminRoleTenant), tc.target, tc.seed); err != nil {
					t.Fatal(err)
				}
			}
			beforeVersion, beforeValue, _ := f.state(t, tc.target)
			out, err := f.service.AdminUserRoleSet(f.ctx, adminRoleRequest(t, tc.actor, tc.target, tc.name, beforeVersion, tc.roles, tc.statements))
			if err != nil || out.Decision.Outcome != authorization.Deny || out.AuthorityVersion != 0 || out.Projection.Revision != 0 {
				t.Fatal("escalation or unauthorized actor was not denied", out.Decision.Outcome, err)
			}
			if version, value, updates := f.state(t, tc.target); version != beforeVersion || !reflect.DeepEqual(value, beforeValue) || updates != 0 {
				t.Fatal("denied role set changed state", version, value, updates)
			}
		})
	}
	f := newAdminRoleFixture(t)
	f.policy.self["admin"] = true
	self := adminRoleRequest(t, "admin", "admin", "self-reduce", 1, []authorization.RoleID{"reader"}, []authorization.StatementID{stmtRead})
	if out, err := f.service.AdminUserRoleSet(f.ctx, self); err != nil || out.Decision.Outcome != authorization.Allow {
		t.Fatal("explicitly allowed self update within own roles", err)
	}
}

func TestAdminUserRoleSetRejectsUnknownCatalogIDsAndInvalidInput(t *testing.T) {
	f := newAdminRoleFixture(t)
	// The actor holds the stale IDs, so only the catalog can reject them.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.user_role_assignments SET role_ids='["auditor","ghost","reader"]',statement_ids=$2::jsonb WHERE user_id=$1`, "admin", `["`+string(stmtRead)+`","`+string(stmtGhost)+`"]`); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]authorization.AdminUserRoleSetRequest{
		"unknown-role":      adminRoleRequest(t, "admin", "target", "unknown-role", 1, []authorization.RoleID{"ghost"}, nil),
		"unknown-statement": adminRoleRequest(t, "admin", "target", "unknown-statement", 1, nil, []authorization.StatementID{stmtGhost}),
		"unsorted":          adminRoleRequest(t, "admin", "target", "unsorted", 1, []authorization.RoleID{"reader", "auditor"}, nil),
		"zero-version":      adminRoleRequest(t, "admin", "target", "zero", 0, nil, nil),
	} {
		if _, err := f.service.AdminUserRoleSet(f.ctx, r); adminRoleKind(err) != authorization.AdminUserRoleSetInvalidInput {
			t.Fatal("invalid role set admitted", name, err)
		}
	}
	if version, _, updates := f.state(t, "target"); version != 1 || updates != 0 {
		t.Fatal("invalid role sets changed state", version, updates)
	}
}

func TestAdminUserRoleSetReplaysAtBoundRevisionAndRejectsMovedCatalog(t *testing.T) {
	f := newAdminRoleFixture(t)
	r := adminRoleRequest(t, "admin", "target", "bound", 1, []authorization.RoleID{"reader"}, nil)
	out, err := f.service.AdminUserRoleSet(f.ctx, r)
	if err != nil || out.Decision.Revision != 9 {
		t.Fatal("commit at current revision", out, err)
	}
	f.catalog.current = 10
	if again, err := f.service.AdminUserRoleSet(f.ctx, r); err != nil || !reflect.DeepEqual(again, out) {
		t.Fatal("retry after the catalog advanced did not replay the original", again, err)
	}
	next := adminRoleRequest(t, "admin", "target", "next", 2, []authorization.RoleID{"auditor"}, nil)
	if out, err := f.service.AdminUserRoleSet(f.ctx, next); err != nil || out.Decision.Revision != 10 || out.AuthorityVersion != 3 {
		t.Fatal("new command not decided at the current revision", out, err)
	}
	if !slices.Equal(f.catalog.revisions, []authorization.Revision{9, 10}) {
		t.Fatal("catalog not checked once per new command at its bound revision", f.catalog.revisions)
	}
	f.catalog.conflict = true
	moved := adminRoleRequest(t, "admin", "target", "moved", 3, []authorization.RoleID{"reader"}, nil)
	if _, err := f.service.AdminUserRoleSet(f.ctx, moved); adminRoleKind(err) != authorization.AdminUserRoleSetConflict {
		t.Fatal("catalog revision conflict not reported as conflict", err)
	}
	if version, value, updates := f.state(t, "target"); version != 3 || !slices.Equal(value.roles, []authorization.RoleID{"auditor"}) || updates != 2 {
		t.Fatal("revision conflict changed state", version, value, updates)
	}
}

func TestAdminRoleRewriteDetachesAndReassignsRemovedIDs(t *testing.T) {
	f := newAdminRoleFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT $1,'bulk'||g,'active',1 FROM generate_series(1,1001) g`, string(adminRoleTenant)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) SELECT $1,'bulk'||g,'["bulk"]','[]',now() FROM generate_series(1,1001) g`, string(adminRoleTenant)); err != nil {
		t.Fatal(err)
	}
	type step struct {
		n   int
		err error
	}
	var steps []step
	f.catalog.inWork = func(ctx context.Context, w Work) {
		for _, run := range []func() (int, error){
			func() (int, error) { return RewriteRoleAssignmentsForRemovedRole(ctx, w, "auditor", "owner-role") },
			func() (int, error) { return RewriteRoleAssignmentsForRemovedRole(ctx, w, "owner-role", "reader") },
			func() (int, error) { return RewriteRoleAssignmentsForRemovedStatement(ctx, w, stmtRead) },
			func() (int, error) { return RewriteRoleAssignmentsForRemovedRole(ctx, w, "bulk", "") },
			func() (int, error) { return RewriteRoleAssignmentsForRemovedRole(ctx, w, "reader", "reader") },
			func() (int, error) { return RewriteRoleAssignmentsForRemovedStatement(ctx, w, "not-a-statement") },
		} {
			n, err := run()
			steps = append(steps, step{n, err})
		}
	}
	r := adminRoleRequest(t, "admin", "target", "with-deletion", 1, []authorization.RoleID{"reader"}, nil)
	if _, err := f.service.AdminUserRoleSet(f.ctx, r); err != nil {
		t.Fatal("role set sharing the deletion Work", err)
	}
	if len(steps) != 6 || steps[0] != (step{2, nil}) || steps[1] != (step{2, nil}) || steps[2] != (step{2, nil}) {
		t.Fatal("rewrites", steps)
	}
	if !errors.As(steps[3].err, new(identity.ConflictError)) || steps[3].n != 0 {
		t.Fatal("rewrite over the bound admitted", steps[3])
	}
	if !errors.As(steps[4].err, new(identity.InvalidInputError)) || !errors.As(steps[5].err, new(identity.InvalidInputError)) {
		t.Fatal("invalid rewrite input admitted", steps[4], steps[5])
	}
	// auditor became owner-role, then owner-role became reader and merged with
	// the held reader; each rewrite advanced the user's authority version.
	for _, user := range []string{"admin", "suspended"} {
		version, value, _ := f.state(t, user)
		if version != 4 || !slices.Equal(value.roles, []authorization.RoleID{"reader"}) || len(value.statements) != 0 {
			t.Fatal("rewritten assignment", user, version, value)
		}
	}
	if version, value, _ := f.state(t, "bulk7"); version != 1 || !slices.Equal(value.roles, []authorization.RoleID{"bulk"}) {
		t.Fatal("bounded rewrite wrote", version, value)
	}
}
