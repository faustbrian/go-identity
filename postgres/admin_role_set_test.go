package postgres

import (
	"context"
	"slices"
	"strings"
	"testing"

	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

func TestAdminRoleSetEscalationRuleCoversAddedAndRemovedEntries(t *testing.T) {
	actor := adminAssignment{roles: []authorization.RoleID{"auditor", "reader"}, statements: []authorization.StatementID{stmtRead}}
	empty := adminAssignment{roles: []authorization.RoleID{}, statements: []authorization.StatementID{}}
	for name, tc := range map[string]struct {
		before, after adminAssignment
		want          bool
	}{
		"grant-held":        {empty, adminAssignment{roles: []authorization.RoleID{"reader"}, statements: []authorization.StatementID{stmtRead}}, true},
		"keep-unheld":       {adminAssignment{roles: []authorization.RoleID{"owner"}}, adminAssignment{roles: []authorization.RoleID{"owner", "reader"}}, true},
		"grant-unheld":      {empty, adminAssignment{roles: []authorization.RoleID{"owner"}}, false},
		"remove-unheld":     {adminAssignment{roles: []authorization.RoleID{"owner"}}, empty, false},
		"grant-unheld-stmt": {empty, adminAssignment{statements: []authorization.StatementID{stmtWrite}}, false},
	} {
		if got := withinActor(actor, tc.before, tc.after); got != tc.want {
			t.Fatal("escalation rule", name, got)
		}
	}
}

func TestAdminRoleSetMigrationAppendsOneForwardStep(t *testing.T) {
	steps, err := (AdminRoleAssignmentMigrationSource{Base: MigrationSource{}, Version: 900}).Load(context.Background())
	if err != nil || len(steps) < 2 || steps[len(steps)-1].Version() != 900 || steps[len(steps)-1].DownSQL() != "" {
		t.Fatal("role assignment migration", err)
	}
	if _, err := (AdminRoleAssignmentMigrationSource{Base: MigrationSource{}, Version: 1}).Load(context.Background()); err == nil {
		t.Fatal("migration version below base admitted")
	}
	if up := steps[len(steps)-1].UpSQL(); !strings.Contains(up, "lock_timeout") || !strings.Contains(up, "user_role_assignments") || strings.Contains(up, "CREATE EXTENSION") || !strings.Contains(up, "USING gin(role_ids jsonb_path_ops)") || !strings.Contains(up, "USING gin(statement_ids jsonb_path_ops)") || strings.Contains(up, "authority_version identity.version NOT NULL,\n updated_at") {
		t.Fatal("role assignment migration SQL", up)
	}
}

func TestAdminRoleSetCommandIDIsCanonicalAndKeyBound(t *testing.T) {
	s := &AdminRoleService{tenant: "tenant-a", config: AdminRoleServiceConfig{KeyAuthority: [32]byte{7}}}
	request := func(key, target string) authorization.AdminUserRoleSetRequest {
		k, _ := authorization.NewIdempotencyKey([]byte(key))
		return authorization.AdminUserRoleSetRequest{Actor: authorization.Subject{Kind: authorization.SubjectUser, ID: "admin"}, Target: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target)}, IdempotencyKey: k, ExpectedVersion: 1}
	}
	a, err := s.commandID(request("k", "target"))
	b, _ := s.commandID(request("k", "target"))
	c, _ := s.commandID(request("k", "other"))
	d, _ := s.commandID(request("k2", "target"))
	if err != nil || a != b || a == c || a == d {
		t.Fatal("command identity not canonical and bound to key, actor and target", err)
	}
}

func TestAdminRoleSetOperationAndBindingAreValid(t *testing.T) {
	if err := adminUserRoleSetOperation().Validate(); err != nil {
		t.Fatal("operation descriptor", err)
	}
	s := &AdminRoleService{tenant: "tenant-a", config: AdminRoleServiceConfig{KeyAuthority: [32]byte{7}}}
	k, _ := authorization.NewIdempotencyKey([]byte("k"))
	id, err := s.commandID(authorization.AdminUserRoleSetRequest{Actor: authorization.Subject{Kind: authorization.SubjectUser, ID: "admin"}, Target: authorization.Subject{Kind: authorization.SubjectUser, ID: "target"}, IdempotencyKey: k, ExpectedVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "target", ActorID: "admin", ActorKind: authzv3.SubjectUser, OperationID: adminUserRoleSetAction, PolicyID: "identity-admin", PolicyVersion: 9, SchemaID: adminUserRoleSetOperation().SchemaID, SchemaVersion: 1, CorrelationID: string(id), RecordID: "target"}
	if _, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: adminUserRoleSetOperation(), Fields: []identity.FeatureField{{Name: "admin.role-set.roles", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "[]"}}}}); err != nil {
		t.Fatal("feature command", err)
	}
}

const (
	stmtRead  = authorization.StatementID("AQEBAQEBAQEBAQEBAQEBAQ")
	stmtWrite = authorization.StatementID("AgICAgICAgICAgICAgICAg")
	stmtGhost = authorization.StatementID("AwMDAwMDAwMDAwMDAwMDAw")
)

func TestAdminRoleSetPhaseRegistersUnderItsOwner(t *testing.T) {
	if _, err := NewContributorRegistry([]Contributor{&adminRoleSetPhase{}}); err != nil {
		t.Fatal("phase registration", err)
	}
}

func TestAdminRoleSetAuditSubjectIsAKernelAuditName(t *testing.T) {
	if !auditName(adminUserRoleSetRecord) {
		t.Fatal("plan and audit subject type must be a kernel audit name")
	}
}

func TestAdminAssignmentDigestIsCanonicalAndRedacting(t *testing.T) {
	a := adminAssignment{roles: []authorization.RoleID{"reader"}, statements: []authorization.StatementID{stmtRead}}
	b := adminAssignment{roles: []authorization.RoleID{"reader"}, statements: []authorization.StatementID{}}
	if len(a.digest()) != 64 || a.digest() != a.digest() || a.digest() == b.digest() || strings.Contains(a.digest(), "reader") {
		t.Fatal("assignment digest", a.digest(), b.digest())
	}
}

func TestAdminRewriteAppliesDetachAndReassign(t *testing.T) {
	before := adminAssignment{roles: []authorization.RoleID{"auditor", "reader"}, statements: []authorization.StatementID{stmtRead, stmtWrite}}
	cases := []struct {
		rewrite adminRewrite
		roles   []authorization.RoleID
		stmts   []authorization.StatementID
	}{
		{adminRewrite{role: "auditor"}, []authorization.RoleID{"reader"}, before.statements},
		{adminRewrite{role: "auditor", replacement: "writer"}, []authorization.RoleID{"reader", "writer"}, before.statements},
		{adminRewrite{role: "auditor", replacement: "reader"}, []authorization.RoleID{"reader"}, before.statements},
		{adminRewrite{statement: stmtRead}, before.roles, []authorization.StatementID{stmtWrite}},
	}
	for _, c := range cases {
		got := c.rewrite.apply(before)
		if !slices.Equal(got.roles, c.roles) || !slices.Equal(got.statements, c.stmts) {
			t.Fatal("rewrite", c.rewrite, got)
		}
	}
	if !slices.Equal(before.roles, []authorization.RoleID{"auditor", "reader"}) {
		t.Fatal("rewrite mutated its input")
	}
}
