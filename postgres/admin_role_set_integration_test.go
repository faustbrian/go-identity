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

type adminRoleCatalog struct {
	roles      []authorization.RoleID
	statements []authorization.StatementID
}

func (c adminRoleCatalog) ContainsAssignment(_ context.Context, revision authorization.Revision, roles []authorization.RoleID, statements []authorization.StatementID) (bool, error) {
	if revision != 9 {
		return false, nil
	}
	return adminHolds(c.roles, roles) && adminHolds(c.statements, statements), nil
}

type adminRoleFixture struct {
	ctx     context.Context
	pool    *database.Pool
	service *AdminRoleService
	policy  *adminRolePolicy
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
	service, err := NewAdminRoleService(pool, repository, adminRoleTenant, AdminRoleServiceConfig{
		Coordinator: CoordinatorConfig{MaximumDuration: 5 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &receipts, AdmissionPolicy: &receipts},
		Audit:       auditing, Lifecycle: outbox, Policy: policy,
		Catalog:  adminRoleCatalog{roles: []authorization.RoleID{"auditor", "owner-role", "reader"}, statements: []authorization.StatementID{stmtRead, stmtWrite}},
		PolicyID: "identity-admin", PolicyRevision: 9, AuditRetentionVersion: 1, KeyAuthority: [32]byte{7}, Clock: clock.System{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &adminRoleFixture{ctx: ctx, pool: pool, service: service, policy: policy}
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
