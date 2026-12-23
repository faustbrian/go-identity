//go:build integration

package postgres

import (
	"errors"
	"slices"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-authorization/v5/rbac"
	identity "github.com/faustbrian/go-identity"
)

var platformUpgradeOperator = authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "deployer"}

// newPlatformUpgradeFixture installs the upgrade history and, with seedOld,
// leaves the catalog as an earlier release seeded it: no
// identity.admin.user-delete built-in, and the user-role-set and
// permission-check built-ins on the identity.platform resource type.
func newPlatformUpgradeFixture(t *testing.T, seedOld bool) *platformStatementFixture {
	t.Helper()
	f := newPlatformFixture(t, false)
	history, err := (PlatformBuiltinUpgradeMigrationSource{Base: PlatformCatalogMigrationSource{Base: MigrationSource{}, Version: 50}, Version: 54}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("upgrade migration", err)
	}
	if !seedOld {
		return f
	}
	// An earlier release had no user deletion and encoded the user-role-set
	// and permission-check built-ins on identity.platform.
	actions, resources := platformBuiltinActions, platformBuiltinResourceOf
	platformBuiltinActions = slices.DeleteFunc(slices.Clone(actions), func(a authorization.Action) bool { return a == adminUserDeleteAction })
	platformBuiltinResourceOf = func(authorization.Action) authorization.ResourceType { return platformResourceType }
	err = platformWork(t, f.ctx, f.pool, func(w Work) error { _, err := f.catalog.InitializePlatformCatalog(f.ctx, w); return err })
	platformBuiltinActions, platformBuiltinResourceOf = actions, resources
	if err != nil {
		t.Fatal("seed earlier release", err)
	}
	return f
}

// platformAdministratorDecides compiles the catalog's current built-in role
// into a real go-authorization RBAC engine, with user holding it, and decides
// action on resource type in tenant.
func (f *platformStatementFixture) platformAdministratorDecides(t *testing.T, user string, action authorization.Action, resource authorization.ResourceType) authorization.Outcome {
	t.Helper()
	snapshot, err := f.catalog.Snapshot(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var permissions []rbac.Permission
	if err := platformWork(t, f.ctx, f.pool, func(w Work) error {
		state, err := loadPlatformCatalogState(f.ctx, w, "deployment-a")
		if err != nil {
			return err
		}
		role, _, ok := state.role(PlatformAdministratorRoleID)
		if !ok {
			t.Fatal("built-in role missing")
		}
		for _, id := range role.Statements {
			current, _, _ := state.statement(id)
			body, err := decodePlatformStatement(current.Body)
			if err != nil {
				return err
			}
			permissions = append(permissions, rbac.Permission{ID: authorization.PolicyID(id), RoleID: rbac.RoleID(role.ID), Tenant: "control-plane", Action: body.Action, ResourceType: body.ResourceType, Effect: authorization.Allow})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	evaluator, err := rbac.New([]rbac.Role{{ID: rbac.RoleID(PlatformAdministratorRoleID), Tenant: "control-plane"}}, permissions,
		[]rbac.Assignment{{ID: "holder", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, RoleID: rbac.RoleID(PlatformAdministratorRoleID), Tenant: "control-plane"}})
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := authorization.NewSnapshot(snapshot.PolicyVersion, authorization.DenyOverrides, authorization.PolicyDefinition{ID: "platform-catalog", Evaluator: evaluator})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(compiled)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := engine.Decide(f.ctx, authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: action, Tenant: "control-plane", Resource: authorization.Resource{Type: resource, ID: "target"}})
	if err != nil {
		t.Fatal(err)
	}
	return decision.Outcome
}

func (f *platformStatementFixture) upgrade(t *testing.T) (PlatformCatalogUpgradeResult, error) {
	t.Helper()
	return f.setup.UpgradeBuiltins(f.ctx, PlatformCatalogUpgradeRequest{Operator: platformUpgradeOperator, Administrator: "root"})
}

// operatorRows is every operator-made statement and role row with its
// version, body or name and statements, which an upgrade must not touch.
func (f *platformStatementFixture) operatorRows(t *testing.T) string {
	t.Helper()
	var rows string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT coalesce(string_agg(r,'|' ORDER BY r),'') FROM (
 SELECT 's:'||statement_id||':'||version||':'||encode(body,'hex')||':'||retiring AS r FROM identity.platform_statements WHERE NOT builtin
 UNION ALL SELECT 'r:'||role_id||':'||version||':'||name||':'||retiring FROM identity.platform_roles WHERE NOT builtin
 UNION ALL SELECT 'm:'||m.role_id||':'||m.statement_id FROM identity.platform_role_statements m JOIN identity.platform_roles r USING(global_authority_id,role_id) WHERE NOT r.builtin) x`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestPlatformUpgradeBuiltinsAddsOnlyMissingActions(t *testing.T) {
	f := newPlatformUpgradeFixture(t, true)
	// Operator-made statement and role exist beside the built-ins.
	made, err := f.create(t, "root", "operator-read", "invoice.read")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.createRole(t, "operator-role", "invoice.reader", "Invoice reader", made.Statement.StatementID); err != nil {
		t.Fatal(err)
	}
	// An operator role and a direct assignment also hold the role-set
	// built-in, so its replaced body widens them too.
	roleSet := platformBuiltinStatementID(adminUserRoleSetAction)
	if _, err := f.createRole(t, "delegate-role", "user.delegate", "User delegate", roleSet); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES('control-plane','reader','[]',$1::jsonb,now())`, `["`+string(roleSet)+`"]`); err != nil {
		t.Fatal(err)
	}
	before, err := f.catalog.Snapshot(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	operator := f.operatorRows(t)
	if operator == "" {
		t.Fatal("fixture has no operator rows")
	}
	// The earlier release's built-ins grant nothing on the user resource.
	if got := f.platformAdministratorDecides(t, "root", adminUserRoleSetAction, adminUserRoleSetSubject); got == authorization.Allow {
		t.Fatal("misencoded built-in granted a role set")
	}
	out, err := f.upgrade(t)
	deletion := platformBuiltinStatementID(adminUserDeleteAction)
	replaced := []authorization.StatementID{platformBuiltinStatementID(adminPermissionCheckAction), platformBuiltinStatementID(adminUserRoleSetAction)}
	slices.Sort(replaced)
	impact := map[authorization.StatementID]PlatformBuiltinReplacement{}
	for _, r := range out.Replaced {
		impact[r.StatementID] = r
	}
	if got := impact[roleSet]; len(out.Replaced) != 2 || out.Replaced[0].StatementID != replaced[0] || out.Replaced[1].StatementID != replaced[1] ||
		got.RoleCount != 1 || !slices.Equal(got.Roles, []authorization.RoleID{"user.delegate"}) || got.AssignmentCount != 1 {
		t.Fatalf("replacement impact %+v", out.Replaced)
	}
	if got := impact[platformBuiltinStatementID(adminPermissionCheckAction)]; got.RoleCount != 0 || len(got.Roles) != 0 || got.AssignmentCount != 0 {
		t.Fatalf("permission-check impact %+v", got)
	}
	if err != nil || !slices.Equal(out.Added, []authorization.StatementID{deletion}) || out.Snapshot.PolicyVersion != before.PolicyVersion+1 || out.Snapshot.StatementCount != before.StatementCount+1 || out.Snapshot.RoleCount != before.RoleCount {
		t.Fatal("upgrade", out, err)
	}
	// A real engine compiled from the upgraded catalog lets a holder delete
	// and set roles on users, ask permission questions and run the platform
	// catalog, and nothing else.
	for _, c := range []struct {
		action   authorization.Action
		resource authorization.ResourceType
		want     authorization.Outcome
	}{
		{adminUserDeleteAction, adminUserRoleSetSubject, authorization.Allow},
		{adminUserRoleSetAction, adminUserRoleSetSubject, authorization.Allow},
		{adminPermissionCheckAction, adminPermissionCheckResource, authorization.Allow},
		{platformRoleCreateAction, platformResourceType, authorization.Allow},
		// The engine denies by default what no statement grants.
		{adminUserDeleteAction, platformResourceType, authorization.Deny},
	} {
		if got := f.platformAdministratorDecides(t, "root", c.action, c.resource); got != c.want {
			t.Fatal("compiled built-in policy", c.action, c.resource, got)
		}
	}
	if got := f.platformAdministratorDecides(t, "root", adminUserDeleteAction, adminUserRoleSetSubject); got != authorization.Allow {
		t.Fatal("holder cannot delete users", got)
	}
	// The replaced built-ins are their next version with the seed body.
	var replacedVersions int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.platform_statements s JOIN identity.platform_statement_versions v USING(global_authority_id,statement_id,version) WHERE s.statement_id=ANY($1) AND s.version=2 AND s.builtin AND v.policy_version=$2`, []string{string(replaced[0]), string(replaced[1])}, int64(out.Snapshot.PolicyVersion)).Scan(&replacedVersions); err != nil || replacedVersions != 2 {
		t.Fatal("replaced built-in versions", replacedVersions, err)
	}
	recomputed, snapshot := f.storedDigest(t)
	if snapshot != out.Snapshot || recomputed != snapshot.Digest {
		t.Fatal("upgrade left the catalog off its digest", snapshot, out.Snapshot)
	}
	if after := f.operatorRows(t); after != operator {
		t.Fatal("upgrade changed operator-made rows", operator, after)
	}
	// The built-in role is at its next version and holds every built-in.
	var version int64
	var held int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT r.version,(SELECT count(*) FROM identity.platform_role_statements m WHERE m.role_id=r.role_id) FROM identity.platform_roles r WHERE r.role_id=$1 AND r.builtin`, string(PlatformAdministratorRoleID)).Scan(&version, &held); err != nil || version != 2 || held != len(platformBuiltinActions) {
		t.Fatal("built-in role", version, held, err)
	}
	var history int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.platform_role_versions WHERE role_id=$1 AND version=2 AND policy_version=$2`, string(PlatformAdministratorRoleID), int64(out.Snapshot.PolicyVersion)).Scan(&history); err != nil || history != 1 {
		t.Fatal("built-in role history", history, err)
	}
	// Running it again on the next release finds nothing and writes no revision.
	versions := f.versions(t)
	again, err := f.upgrade(t)
	if err != nil || len(again.Added) != 0 || len(again.Replaced) != 0 || again.Snapshot != out.Snapshot || f.versions(t) != versions {
		t.Fatal("repeat upgrade", again, err)
	}
	var upgrades, audits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.platform_builtin_upgrades),(SELECT count(*) FROM public.identity_test_audits a JOIN identity.platform_builtin_upgrades u ON u.command_id=a.command_id)`).Scan(&upgrades, &audits); err != nil || upgrades != 2 || audits != 2 {
		t.Fatal("each upgrade attempt recorded and audited once", upgrades, audits, err)
	}
}

func TestPlatformUpgradeBuiltinsOnACurrentSeedChangesNothing(t *testing.T) {
	f := newPlatformUpgradeFixture(t, false)
	if _, err := f.upgrade(t); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("upgrade of an uninitialized catalog", err)
	}
	if _, err := f.setup.InitializeCatalog(f.ctx, platformInitRequest(t, "deployer", "deploy-1")); err != nil {
		t.Fatal(err)
	}
	before, err := f.catalog.Snapshot(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.upgrade(t)
	if err != nil || len(out.Added) != 0 || len(out.Replaced) != 0 || out.Snapshot != before || f.versions(t) != 1 {
		t.Fatal("upgrade of a current seed", out, err)
	}
}

func TestPlatformUpgradeBuiltinsRefusesAnOperatorStatementWithABuiltinID(t *testing.T) {
	f := newPlatformUpgradeFixture(t, true)
	// Demote a built-in statement to operator-made: the upgrade must not
	// take it over or touch it.
	id := platformBuiltinStatementID("identity.admin.permission-check")
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	advancePlatformRevision(t, f.ctx, tx, 2)
	if _, err := tx.Exec(f.ctx, `UPDATE identity.platform_statements SET builtin=false WHERE statement_id=$1`, string(id)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	before, err := f.catalog.Snapshot(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.upgrade(t); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("upgrade took over an operator statement", err)
	}
	if after, err := f.catalog.Snapshot(f.ctx); err != nil || after != before {
		t.Fatal("refused upgrade changed the catalog", after, err)
	}
}

func TestPlatformUpgradeBuiltinsRequiresTheSetupOperator(t *testing.T) {
	f := newPlatformUpgradeFixture(t, true)
	versions := f.versions(t)
	for name, r := range map[string]PlatformCatalogUpgradeRequest{
		"user operator":          {Operator: platformActor("root"), Administrator: "root"},
		"inactive administrator": {Operator: platformUpgradeOperator, Administrator: "suspended"},
		"unknown administrator":  {Operator: platformUpgradeOperator, Administrator: "ghost"},
	} {
		if _, err := f.setup.UpgradeBuiltins(f.ctx, r); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal(name, err)
		}
	}
	if f.versions(t) != versions {
		t.Fatal("refused upgrade wrote a revision")
	}
}
