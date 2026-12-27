//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

const adminRoleTenant = identity.TenantID("tenant-a")

// adminRolePolicy allows the role-set action for listed actors, and the
// separate self-target resource only for listed self actors.
type adminRolePolicy struct {
	admins, self, checkers map[authorization.SubjectID]bool
	calls                  int
	// onDecide runs once, inside the first decision, standing in for an
	// authority change that commits while the actor is being decided.
	onDecide func()
}

func (p *adminRolePolicy) Decide(_ context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	p.calls++
	if hook := p.onDecide; hook != nil {
		p.onDecide = nil
		hook()
	}
	switch d.Request.Action {
	case adminPermissionCheckAction:
		outcome := authorization.Deny
		if p.checkers[d.Request.Subject.ID] && d.Request.Resource.Type == adminPermissionCheckResource && d.Request.Resource.ID == authorization.ResourceID(adminRoleTenant) {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
	case "document.read":
		// The evaluated question carries diagnostics a check must not reveal.
		diagnostics := authorization.Decision{Reason: "matched-editors", MatchedPolicyIDs: []authorization.PolicyID{"policy-editors"}, Trace: []authorization.TraceEntry{{}}, Revision: d.PolicyRevision}
		switch d.Request.Subject.ID {
		case "target":
			diagnostics.Outcome = authorization.Allow
		case "suspended":
			diagnostics.Outcome = authorization.NotApplicable
		default:
			diagnostics.Outcome = authorization.Deny
		}
		return diagnostics, nil
	}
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

// adminRoleCatalog reports a movable current revision and records every
// revision it was asked about.
type adminRoleCatalog struct {
	current    authorization.Revision
	conflict   bool
	roles      []authorization.RoleID
	statements []authorization.StatementID
	revisions  []authorization.Revision
	// retiring IDs stay known to ContainsAssignment.
	retiringRoles      []authorization.RoleID
	retiringStatements []authorization.StatementID
	// beforeCheck runs once at the first in-Work check, after the preflight
	// and before the user locks.
	beforeCheck func()
}

func (c *adminRoleCatalog) Retiring(ctx context.Context, w Work, revision authorization.Revision, roles []authorization.RoleID, statements []authorization.StatementID) ([]authorization.RoleID, []authorization.StatementID, error) {
	rows, err := w.Query(ctx, `SELECT 1`)
	if err != nil {
		return nil, nil, err
	}
	rows.Close()
	if c.conflict || revision != c.current {
		return nil, nil, authorization.ErrRevisionConflict
	}
	var outRoles []authorization.RoleID
	for _, id := range roles {
		if slices.Contains(c.retiringRoles, id) {
			outRoles = append(outRoles, id)
		}
	}
	var outStatements []authorization.StatementID
	for _, id := range statements {
		if slices.Contains(c.retiringStatements, id) {
			outStatements = append(outStatements, id)
		}
	}
	return outRoles, outStatements, nil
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
	if hook := c.beforeCheck; hook != nil {
		c.beforeCheck = nil
		hook()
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
	repo    *Repository
	log     *bytes.Buffer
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
	for _, user := range []string{"admin", "target", "suspended", "platform"} {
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
	// The platform administrator runs catalog rewrites.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,'platform','["owner-role","reader"]','[]',now())`, string(adminRoleTenant)); err != nil {
		t.Fatal(err)
	}
	policy := &adminRolePolicy{admins: map[authorization.SubjectID]bool{"admin": true, "suspended": true, "platform": true}, self: map[authorization.SubjectID]bool{}}
	// Receipt reads are allowed for the actor that issued the command.
	receipts := CommandQueryPolicy{Authorization: adminReceiptPolicy{}, Clock: clock.System{}, PolicyVersion: 9}
	auditing := &anonymousCreationAuditPhase{}
	outbox := &recoveryLifecyclePhase{}
	log := &bytes.Buffer{}
	catalog := &adminRoleCatalog{current: 9, roles: []authorization.RoleID{"auditor", "owner-role", "reader"}, statements: []authorization.StatementID{stmtRead, stmtWrite}}
	service, err := NewAdminRoleService(pool, repository, adminRoleTenant, AdminRoleServiceConfig{
		Coordinator: CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 5 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &receipts, AdmissionPolicy: &receipts},
		Audit:       auditing, Lifecycle: outbox, Policy: policy,
		Catalog:  catalog,
		PolicyID: "identity-admin", AuditRetentionVersion: 1, KeyAuthority: [32]byte{7}, Clock: clock.System{}, SecurityLog: slog.New(slog.NewJSONHandler(log, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &adminRoleFixture{ctx: ctx, pool: pool, service: service, policy: policy, catalog: catalog, repo: repository, log: log}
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
		// The unknown IDs are refused inside Work; a same-key retry recovers
		// the journaled refusal as the same InvalidInput.
		for attempt := range 2 {
			if _, err := f.service.AdminUserRoleSet(f.ctx, r); adminRoleKind(err) != authorization.AdminUserRoleSetInvalidInput {
				t.Fatal("invalid role set admitted", name, attempt, err)
			}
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
	for attempt := range 2 {
		if _, err := f.service.AdminUserRoleSet(f.ctx, moved); adminRoleKind(err) != authorization.AdminUserRoleSetConflict || !errors.Is(err, ErrAdminRoleCatalogMoved) {
			t.Fatal("catalog revision conflict not reported as a distinct conflict", attempt, err)
		}
	}
	if _, err := f.service.AdminUserRoleSet(f.ctx, adminRoleRequest(t, "admin", "target", "stale-version", 1, nil, nil)); errors.Is(err, ErrAdminRoleCatalogMoved) {
		t.Fatal("version conflict reported as a moved catalog", err)
	}
	if version, value, updates := f.state(t, "target"); version != 3 || !slices.Equal(value.roles, []authorization.RoleID{"auditor"}) || updates != 2 {
		t.Fatal("revision conflict changed state", version, value, updates)
	}
}

func TestAdminUserRoleSetDeniesActorDemotedWhileWaitingAndReplaysDeny(t *testing.T) {
	for name, demotion := range map[string]struct {
		roles  string
		denied bool
	}{
		// A takes away the reader role C's actor is granting.
		"demoted": {roles: `["auditor"]`, denied: true},
		// A changes the actor's authority without touching the held roles.
		"authority-advanced": {roles: `["auditor","reader"]`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAdminRoleFixture(t)
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(f.ctx)
			if _, err := tx.Exec(f.ctx, `SELECT 1 FROM identity.users WHERE tenant_id=$1 AND user_id='admin' FOR UPDATE`, string(adminRoleTenant)); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(f.ctx, `UPDATE identity.user_role_assignments SET role_ids=$2::jsonb WHERE tenant_id=$1 AND user_id='admin'`, string(adminRoleTenant), demotion.roles); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(f.ctx, `UPDATE identity.users SET authority_version=authority_version+1,version=version+1 WHERE tenant_id=$1 AND user_id='admin'`, string(adminRoleTenant)); err != nil {
				t.Fatal(err)
			}
			r := adminRoleRequest(t, "admin", "target", "while-demoted", 1, []authorization.RoleID{"reader"}, nil)
			type outcome struct {
				out authorization.AdminUserRoleSetResult
				err error
			}
			done := make(chan outcome, 1)
			go func() {
				out, err := f.service.AdminUserRoleSet(f.ctx, r)
				done <- outcome{out, err}
			}()
			// C passed its preflight against the old assignment and now waits
			// for the actor's row lock that A holds.
			deadline := time.Now().Add(5 * time.Second)
			for {
				var waiting int
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting > 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("role set never waited for the actor lock")
				}
				time.Sleep(20 * time.Millisecond)
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			first := <-done
			if demotion.denied {
				if first.err != nil || first.out.Decision.Outcome != authorization.Deny || first.out.AuthorityVersion != 0 {
					t.Fatal("demoted actor granted a role it lost", first.out, first.err)
				}
				again, err := f.service.AdminUserRoleSet(f.ctx, r)
				if err != nil || !reflect.DeepEqual(again, first.out) {
					t.Fatal("same-key retry after an in-Work denial changed shape", again, err)
				}
			} else if adminRoleKind(first.err) != authorization.AdminUserRoleSetConflict {
				t.Fatal("actor authority advanced after preflight was not a conflict", first.out, first.err)
			}
			if version, value, updates := f.state(t, "target"); version != 1 || len(value.roles) != 0 || updates != 0 {
				t.Fatal("refused role set changed the target", version, value, updates)
			}
		})
	}
}

func TestAdminUserRoleSetRefusesInactiveTargets(t *testing.T) {
	f := newAdminRoleFixture(t)
	for _, status := range []string{"suspended", "deleted", "anonymized"} {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status=$2 WHERE tenant_id=$1 AND user_id='target'`, string(adminRoleTenant), status); err != nil {
			t.Fatal(status, err)
		}
		r := adminRoleRequest(t, "admin", "target", "inactive-"+status, 1, []authorization.RoleID{"reader"}, nil)
		if _, err := f.service.AdminUserRoleSet(f.ctx, r); adminRoleKind(err) != authorization.AdminUserRoleSetConflict {
			t.Fatal("role set admitted for target", status, err)
		}
	}
	if version, _, updates := f.state(t, "target"); version != 1 || updates != 0 {
		t.Fatal("inactive target changed", version, updates)
	}
}

func TestAdminUserRoleSetInvalidatesTargetSession(t *testing.T) {
	f := newAdminRoleFixture(t)
	snapshot := func(t *testing.T) session.AuthoritySnapshot {
		t.Helper()
		status, err := f.repo.GetStatus(f.ctx, identity.UserStatusQuery{TenantID: adminRoleTenant, UserID: "target"})
		if err != nil {
			t.Fatal(err)
		}
		other := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
		s, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: other("global"), Tenant: other("tenant"), User: session.AuthorityBinding{ScopeKey: "user:tenant-a/target", Version: status.AuthorityVersion}, Identifier: other("identifier"), Credential: other("credential"), SessionFamily: other("family"), Session: other("session"), Authorization: other("authorization")})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	existing := snapshot(t)
	r := adminRoleRequest(t, "admin", "target", "session", 1, []authorization.RoleID{"reader"}, nil)
	if _, err := f.service.AdminUserRoleSet(f.ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := existing.CompareCurrent(snapshot(t)); !errors.Is(err, session.ErrAuthorityMismatch) {
		t.Fatal("session issued before the role change still matches current authority", err)
	}
}

func TestNewAdminRoleServiceRequiresValidReceiptPolicies(t *testing.T) {
	f := newAdminRoleFixture(t)
	config := f.service.config
	zero := CommandQueryPolicy{Authorization: adminReceiptPolicy{}, Clock: clock.System{}}
	config.Coordinator.QueryPolicy = &zero
	if _, err := NewAdminRoleService(f.pool, f.repo, adminRoleTenant, config); err == nil {
		t.Fatal("receipt policy without a version admitted")
	}
}

func TestAdminRoleRewriteDrainsDeletedIDsThroughOwner(t *testing.T) {
	f := newAdminRoleFixture(t)
	platform := authorization.Subject{Kind: authorization.SubjectUser, ID: "platform"}
	audits := func(t *testing.T) int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.identity_test_audits WHERE succeeded`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The catalog deleted auditor; it is reassigned to owner-role.
	f.catalog.roles = []authorization.RoleID{"owner-role", "reader"}
	first, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "auditor", Replacement: "owner-role", Limit: 1})
	if err != nil || first.Rewritten != 1 || first.Next != "admin" || !first.Remaining || len(first.Refused) != 0 {
		t.Fatal("first batch", first, err)
	}
	rest, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "auditor", Replacement: "owner-role", Limit: 100, AfterUserID: first.Next})
	if err != nil || rest.Rewritten != 1 || rest.Next != "suspended" || rest.Remaining || len(rest.Refused) != 0 {
		t.Fatal("second batch", rest, err)
	}
	// The suspended user is rewritten too: dropping a deleted ID reaches every user.
	for _, user := range []string{"admin", "suspended"} {
		version, value, updates := f.state(t, user)
		if version != 2 || !slices.Equal(value.roles, []authorization.RoleID{"owner-role", "reader"}) || updates != 1 {
			t.Fatal("reassigned", user, version, value, updates)
		}
	}
	if n := audits(t); n != 2 {
		t.Fatal("each rewritten user must have its own audit record", n)
	}
	if again, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "auditor", Replacement: "owner-role", Limit: 100}); err != nil || again.Rewritten != 0 || again.Remaining || len(again.Refused) != 0 {
		t.Fatal("drained rewrite found more work", again, err)
	}
	// The catalog deleted the read statement; it is detached.
	f.catalog.statements = []authorization.StatementID{stmtWrite}
	if out, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, StatementID: stmtRead, Limit: 100}); err != nil || out.Rewritten != 2 {
		t.Fatal("statement detach", out, err)
	}
	if version, value, updates := f.state(t, "admin"); version != 3 || len(value.statements) != 0 || updates != 2 {
		t.Fatal("detached statement", version, value, updates)
	}
	// A role that still exists cannot be rewritten past the escalation rule.
	if _, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "reader", Limit: 100}); adminRoleKind(err) != authorization.AdminUserRoleSetConflict {
		t.Fatal("rewrite of a live role admitted", err)
	}
	// The actor must hold a replacement it grants.
	f.catalog.roles = []authorization.RoleID{"owner-role", "writer"}
	// Every holder is a definite denial, reported rather than blocking.
	if out, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "reader", Replacement: "writer", Limit: 100}); err != nil || out.Rewritten != 0 || !slices.Equal(out.Refused, []identity.UserID{"admin", "platform", "suspended"}) {
		t.Fatal("rewrite granted an unheld replacement", out, err)
	}
	if version, value, _ := f.state(t, "admin"); version != 3 || !slices.Equal(value.roles, []authorization.RoleID{"owner-role", "reader"}) {
		t.Fatal("refused rewrites changed state", version, value)
	}
	for name, r := range map[string]AdminRoleRewrite{
		"no-limit":       {Actor: platform, RoleID: "reader"},
		"over-limit":     {Actor: platform, RoleID: "reader", Limit: 101},
		"both-ids":       {Actor: platform, RoleID: "reader", StatementID: stmtWrite, Limit: 1},
		"self-replace":   {Actor: platform, RoleID: "reader", Replacement: "reader", Limit: 1},
		"statement-swap": {Actor: platform, StatementID: stmtWrite, Replacement: "reader", Limit: 1},
		"bad-cursor":     {Actor: platform, RoleID: "reader", Limit: 1, AfterUserID: "bad cursor"},
	} {
		if out, err := f.service.RewriteRemovedAssignment(f.ctx, r); adminRoleKind(err) != authorization.AdminUserRoleSetInvalidInput || !out.Remaining {
			t.Fatal("invalid rewrite admitted", name, out, err)
		}
	}
}

func TestAdminRoleRewriteSkipsRefusedSelfTargetAndContinues(t *testing.T) {
	f := newAdminRoleFixture(t)
	f.catalog.roles = []authorization.RoleID{"owner-role", "reader"}
	// admin holds auditor itself and has no self-target allow: a definite
	// denial that must not stop the rewrite of the users after it.
	out, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: authorization.Subject{Kind: authorization.SubjectUser, ID: "admin"}, RoleID: "auditor", Limit: 100})
	if err != nil || out.Rewritten != 1 || !slices.Equal(out.Refused, []identity.UserID{"admin"}) || out.Next != "suspended" || out.Remaining {
		t.Fatal("refused self-target blocked the batch", out, err)
	}
	if version, value, _ := f.state(t, "suspended"); version != 2 || !slices.Equal(value.roles, []authorization.RoleID{"reader"}) {
		t.Fatal("user after the refused one not rewritten", version, value)
	}
	if version, value, _ := f.state(t, "admin"); version != 1 || !slices.Equal(value.roles, []authorization.RoleID{"auditor", "reader"}) {
		t.Fatal("refused user changed", version, value)
	}
}

func TestAdminUserRoleSetLogsPreReservationEscalationDenial(t *testing.T) {
	f := newAdminRoleFixture(t)
	r := adminRoleRequest(t, "admin", "target", "escalate", 1, []authorization.RoleID{"owner-role"}, nil)
	if out, err := f.service.AdminUserRoleSet(f.ctx, r); err != nil || out.Decision.Outcome != authorization.Deny {
		t.Fatal("escalation not denied", out, err)
	}
	var entry map[string]any
	if err := json.Unmarshal(f.log.Bytes(), &entry); err != nil {
		t.Fatal("one structured denial record", f.log.String(), err)
	}
	if entry["level"] != "WARN" || entry["event"] != "identity.admin.user-role-set.denied" || entry["reason"] != "escalation" || entry["actor_id"] != "admin" || entry["target_id"] != "target" || entry["role_count"] != float64(1) {
		t.Fatal("denial record fields", entry)
	}
	if id, ok := entry["command_id"].(string); !ok || id == "" {
		t.Fatal("denial record has no command id", entry)
	}
	if bytes.Contains(f.log.Bytes(), []byte("owner-role")) || bytes.Contains(f.log.Bytes(), []byte("escalate")) {
		t.Fatal("denial record leaks role IDs or the request key", f.log.String())
	}
	f.log.Reset()
	notAdmin := adminRoleRequest(t, "target", "admin", "policy", 1, nil, nil)
	if out, err := f.service.AdminUserRoleSet(f.ctx, notAdmin); err != nil || out.Decision.Outcome != authorization.Deny {
		t.Fatal("policy denial", out, err)
	}
	entry = nil
	if err := json.Unmarshal(f.log.Bytes(), &entry); err != nil || entry["reason"] != "policy" || entry["actor_id"] != "target" {
		t.Fatal("policy denial record", f.log.String(), err)
	}
	if id, ok := entry["command_id"].(string); !ok || id == "" {
		t.Fatal("policy denial record has no command id", entry)
	}
}

func TestAdminUserRoleSetKeepsButNeverAddsRetiringIDs(t *testing.T) {
	f := newAdminRoleFixture(t)
	f.catalog.retiringRoles = []authorization.RoleID{"auditor"}
	f.catalog.retiringStatements = []authorization.StatementID{stmtRead}
	add := adminRoleRequest(t, "admin", "target", "add-retiring", 1, []authorization.RoleID{"auditor"}, nil)
	for attempt := range 2 {
		if _, err := f.service.AdminUserRoleSet(f.ctx, add); adminRoleKind(err) != authorization.AdminUserRoleSetInvalidInput {
			t.Fatal("retiring role added", attempt, err)
		}
	}
	addStatement := adminRoleRequest(t, "admin", "target", "add-retiring-statement", 1, nil, []authorization.StatementID{stmtRead})
	if _, err := f.service.AdminUserRoleSet(f.ctx, addStatement); adminRoleKind(err) != authorization.AdminUserRoleSetInvalidInput {
		t.Fatal("retiring statement added", err)
	}
	if version, _, updates := f.state(t, "target"); version != 1 || updates != 0 {
		t.Fatal("refused retiring addition changed state", version, updates)
	}
	// suspended already holds auditor and the read statement: a set that keeps
	// them and adds a live role is allowed. The platform actor holds neither
	// retiring ID, but keeping them changes nothing it must hold.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='active' WHERE tenant_id=$1 AND user_id='suspended'`, string(adminRoleTenant)); err != nil {
		t.Fatal(err)
	}
	keep := adminRoleRequest(t, "platform", "suspended", "keep-retiring", 1, []authorization.RoleID{"auditor", "owner-role", "reader"}, []authorization.StatementID{stmtRead})
	if out, err := f.service.AdminUserRoleSet(f.ctx, keep); err != nil || out.Decision.Outcome != authorization.Allow {
		t.Fatal("holder could not keep a retiring ID", out, err)
	}
}

func TestAdminRoleRewriteDrainsRetiringIDs(t *testing.T) {
	f := newAdminRoleFixture(t)
	platform := authorization.Subject{Kind: authorization.SubjectUser, ID: "platform"}
	// A replacement that is itself retiring would be an addition.
	f.catalog.retiringRoles = []authorization.RoleID{"auditor", "owner-role"}
	if _, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "auditor", Replacement: "owner-role", Limit: 100}); adminRoleKind(err) != authorization.AdminUserRoleSetInvalidInput {
		t.Fatal("retiring replacement added", err)
	}
	// owner-role stops retiring, which a real catalog records as a new
	// revision; auditor is still in the catalog but retiring.
	f.catalog.current, f.catalog.retiringRoles = 10, []authorization.RoleID{"auditor"}
	out, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "auditor", Replacement: "owner-role", Limit: 100})
	if err != nil || out.Rewritten != 2 || len(out.Refused) != 0 {
		t.Fatal("retiring role not drained", out, err)
	}
	if version, value, _ := f.state(t, "admin"); version != 2 || !slices.Equal(value.roles, []authorization.RoleID{"owner-role", "reader"}) {
		t.Fatal("drained assignment", version, value)
	}
	// A live, non-retiring role stays out of reach, and the stopped batch
	// still reports remaining work.
	f.catalog.retiringRoles = nil
	if out, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "reader", Limit: 100}); adminRoleKind(err) != authorization.AdminUserRoleSetConflict || !out.Remaining || out.Next != "" {
		t.Fatal("live role rewritten", out, err)
	}
}

func TestAdminRoleRewriteDrainsAUserHoldingTwoDeletedIDs(t *testing.T) {
	f := newAdminRoleFixture(t)
	platform := authorization.Subject{Kind: authorization.SubjectUser, ID: "platform"}
	// Both of admin's roles are gone from the catalog; dropping one leaves the
	// other in the assignment, which must not block the drain.
	f.catalog.roles = []authorization.RoleID{"owner-role"}
	if out, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "auditor", Limit: 100}); err != nil || out.Rewritten != 2 || len(out.Refused) != 0 {
		t.Fatal("first deleted ID", out, err)
	}
	if out, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "reader", Replacement: "owner-role", Limit: 100}); err != nil || out.Rewritten != 2 || !slices.Equal(out.Refused, []identity.UserID{"platform"}) {
		t.Fatal("second deleted ID", out, err)
	}
	if version, value, _ := f.state(t, "admin"); version != 3 || !slices.Equal(value.roles, []authorization.RoleID{"owner-role"}) {
		t.Fatal("drained assignment", version, value)
	}
	// A replacement the catalog lacks is still refused, even from an actor
	// that holds it.
	f.catalog.roles = nil
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.user_role_assignments SET role_ids='["ghost","owner-role"]' WHERE tenant_id=$1 AND user_id='platform'`, string(adminRoleTenant)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: platform, RoleID: "owner-role", Replacement: "ghost", Limit: 100}); adminRoleKind(err) != authorization.AdminUserRoleSetInvalidInput {
		t.Fatal("unknown replacement admitted", err)
	}
}

func TestAdminRoleRewriteConflictsWhenAssignmentChangesAfterPreflight(t *testing.T) {
	f := newAdminRoleFixture(t)
	f.catalog.roles = []authorization.RoleID{"owner-role", "reader"}
	// Between admin's preflight and its locks, reader is dropped from admin's
	// assignment directly, without an authority version advance. The rewrite
	// computed from the preflight would now add reader, which it never
	// checked against the catalog.
	f.catalog.beforeCheck = func() {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.user_role_assignments SET role_ids='["auditor"]' WHERE tenant_id=$1 AND user_id='admin'`, string(adminRoleTenant)); err != nil {
			t.Error(err)
		}
	}
	out, err := f.service.RewriteRemovedAssignment(f.ctx, AdminRoleRewrite{Actor: authorization.Subject{Kind: authorization.SubjectUser, ID: "platform"}, RoleID: "auditor", Limit: 100})
	if adminRoleKind(err) != authorization.AdminUserRoleSetConflict || !out.Remaining || out.Rewritten != 0 {
		t.Fatal("rewrite added an unchecked ID after the assignment moved", out, err)
	}
	if version, value, updates := f.state(t, "admin"); version != 1 || !slices.Equal(value.roles, []authorization.RoleID{"auditor"}) || updates != 0 {
		t.Fatal("conflicting rewrite changed state", version, value, updates)
	}
}

func TestAdminUserRoleSetConflictsWhenActorAuthorityChangesDuringDecision(t *testing.T) {
	f := newAdminRoleFixture(t)
	// The demotion keeps admin's roles, so only the authority version tells
	// the role set that the actor it decided is no longer current.
	f.policy.onDecide = func() {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET authority_version=authority_version+1,version=version+1 WHERE tenant_id=$1 AND user_id='admin'`, string(adminRoleTenant)); err != nil {
			t.Error(err)
		}
	}
	r := adminRoleRequest(t, "admin", "target", "demoted-during-decision", 1, []authorization.RoleID{"reader"}, nil)
	if out, err := f.service.AdminUserRoleSet(f.ctx, r); adminRoleKind(err) != authorization.AdminUserRoleSetConflict {
		t.Fatal("role set admitted an actor whose authority changed after it was decided", out, err)
	}
	if version, value, updates := f.state(t, "target"); version != 1 || len(value.roles) != 0 || updates != 0 {
		t.Fatal("refused role set changed the target", version, value, updates)
	}
}

func TestAdminUserRoleSetWithAdmissionRechecksSessionInsideWork(t *testing.T) {
	f := newAdminRoleFixture(t)
	calls := 0
	var result error
	var seen []authorization.AdminUserRoleSetRequest
	admit := func(ctx context.Context, w Work, r authorization.AdminUserRoleSetRequest) error {
		calls++
		seen = append(seen, r)
		// The recheck reads through the role set's own transaction.
		rows, err := w.Query(ctx, `SELECT 1`)
		if err != nil {
			return err
		}
		rows.Close()
		return result
	}
	// An outage is not a refusal: the Work aborts with a journaled
	// dependency-failure, so the attempt and its same-key retry are both
	// Unavailable, never Unauthenticated, and nothing is written.
	result = errors.New("private session store outage")
	outage := adminRoleRequest(t, "admin", "target", "session-outage", 1, []authorization.RoleID{"auditor"}, nil)
	for attempt := range 2 {
		if _, err := f.service.AdminUserRoleSetWithAdmission(f.ctx, outage, admit); adminRoleKind(err) != authorization.AdminUserRoleSetUnavailable {
			t.Fatal("admit outage not a definite unavailable", attempt, err)
		}
	}
	if calls != 1 || !reflect.DeepEqual(seen[0], outage) {
		t.Fatal("admit not run once with the exact request it guards", calls)
	}
	id, err := f.service.commandID(outage)
	if err != nil {
		t.Fatal(err)
	}
	var state, class string
	raw, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,terminal_class FROM identity.commands WHERE command_id=$1`, raw).Scan(&state, &class); err != nil || state != "aborted" || class != "dependency-failure" {
		t.Fatal("outage not journaled as a terminal dependency-failure", state, class, err)
	}
	if version, _, updates := f.state(t, "target"); version != 1 || updates != 0 {
		t.Fatal("admit outage changed the target", version, updates)
	}
	result = nil
	accepted := adminRoleRequest(t, "admin", "target", "session-accepted", 1, []authorization.RoleID{"reader"}, nil)
	if out, err := f.service.AdminUserRoleSetWithAdmission(f.ctx, accepted, admit); err != nil || out.Decision.Outcome != authorization.Allow {
		t.Fatal("accepted session custody did not commit", out, err)
	}
	// A definite refusal is journaled and replayed without another recheck.
	calls, result = 0, identity.ForbiddenError{}
	refused := adminRoleRequest(t, "admin", "target", "session-refused", 2, []authorization.RoleID{"auditor"}, nil)
	for attempt := range 2 {
		if out, err := f.service.AdminUserRoleSetWithAdmission(f.ctx, refused, admit); adminRoleKind(err) != authorization.AdminUserRoleSetUnauthenticated {
			t.Fatal("refused session custody did not refuse the role set", attempt, out, err)
		}
	}
	if calls != 1 {
		t.Fatal("the journaled refusal was not replayed without a second session recheck", calls)
	}
	if version, value, updates := f.state(t, "target"); version != 2 || !slices.Equal(value.roles, []authorization.RoleID{"reader"}) || updates != 1 {
		t.Fatal("refused session changed the target", version, value, updates)
	}
	if _, err := f.service.AdminUserRoleSetWithAdmission(f.ctx, refused, nil); adminRoleKind(err) != authorization.AdminUserRoleSetInvalidInput {
		t.Fatal("missing admission hook admitted", err)
	}
}

func TestAdminUserRoleSetJournalsCancellationInsideWork(t *testing.T) {
	f := newAdminRoleFixture(t)
	r := adminRoleRequest(t, "admin", "target", "interrupted", 1, []authorization.RoleID{"reader"}, nil)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	// The caller cancels while the Work runs; the abort still has its own
	// bounded time, so it journals a definite cancelled outcome.
	admit := func(context.Context, Work, authorization.AdminUserRoleSetRequest) error { cancel(); return nil }
	if _, err := f.service.AdminUserRoleSetWithAdmission(ctx, r, admit); adminRoleKind(err) != authorization.AdminUserRoleSetCancelled {
		t.Fatal("cancelled Work not reported as cancelled", err)
	}
	never := func(context.Context, Work, authorization.AdminUserRoleSetRequest) error {
		t.Error("replay reran the Work")
		return nil
	}
	if _, err := f.service.AdminUserRoleSetWithAdmission(f.ctx, r, never); adminRoleKind(err) != authorization.AdminUserRoleSetCancelled {
		t.Fatal("same-key retry did not replay the cancellation", err)
	}
	if state, class := adminRoleJournal(t, f, r); state != "aborted" || class != "cancelled" {
		t.Fatal("cancellation not journaled with its terminal class", state, class)
	}
	// A caller deadline that passes inside the Work races the abort's own
	// cleanup. Either the abort still journals a definite deadline-exceeded,
	// replayed on the same key, or it has no time left and the command stays
	// pending: an unknown commit that a same-key retry reconciles once the
	// lease lapses. Neither leaves the key stuck.
	config := f.service.config
	config.Coordinator.LeaseDuration = 2 * time.Second
	shortLease, err := NewAdminRoleService(f.pool, f.service.domain, adminRoleTenant, config)
	if err != nil {
		t.Fatal(err)
	}
	wait := func(ctx context.Context, _ Work, _ authorization.AdminUserRoleSetRequest) error {
		<-ctx.Done()
		return nil
	}
	var pending *authorization.AdminUserRoleSetRequest
	for attempt := range 8 {
		late := adminRoleRequest(t, "admin", "target", "deadline-"+strconv.Itoa(attempt), 1, []authorization.RoleID{"reader"}, nil)
		short, stop := context.WithTimeout(f.ctx, 300*time.Millisecond)
		_, err := shortLease.AdminUserRoleSetWithAdmission(short, late, wait)
		stop()
		switch adminRoleKind(err) {
		case authorization.AdminUserRoleSetDeadlineExceeded:
			if state, class := adminRoleJournal(t, f, late); state != "aborted" || class != "deadline-exceeded" {
				t.Fatal("definite deadline not journaled", state, class)
			}
			if _, err := shortLease.AdminUserRoleSetWithAdmission(f.ctx, late, never); adminRoleKind(err) != authorization.AdminUserRoleSetDeadlineExceeded {
				t.Fatal("same-key retry did not replay the deadline", err)
			}
		case authorization.AdminUserRoleSetUnknownCommit:
			if state, _ := adminRoleJournal(t, f, late); state != "pending" {
				t.Fatal("unknown commit not left pending", state)
			}
			pending = &late
		default:
			t.Fatal("expired Work reported neither a deadline nor an unknown commit", err)
		}
		if pending != nil {
			break
		}
	}
	if pending == nil {
		t.Fatal("no expired Work was left pending to reconcile")
	}
	time.Sleep(2*time.Second + 200*time.Millisecond)
	if _, err := shortLease.AdminUserRoleSetWithAdmission(f.ctx, *pending, never); adminRoleKind(err) != authorization.AdminUserRoleSetUnavailable {
		t.Fatal("same-key retry after the lease did not settle as unavailable", err)
	}
	if state, _ := adminRoleJournal(t, f, *pending); state == "pending" {
		t.Fatal("reconciled command still pending")
	}
	if version, _, updates := f.state(t, "target"); version != 1 || updates != 0 {
		t.Fatal("interrupted role sets changed the target", version, updates)
	}
}

func adminRoleJournal(t *testing.T, f *adminRoleFixture, r authorization.AdminUserRoleSetRequest) (string, string) {
	t.Helper()
	id, err := f.service.commandID(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	var state string
	var class *string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,terminal_class FROM identity.commands WHERE command_id=$1`, raw).Scan(&state, &class); err != nil {
		t.Fatal(err)
	}
	if class == nil {
		return state, ""
	}
	return state, *class
}

// Anonymization erases the target's role-set evidence. A same-key replay of
// the committed command then has no receipt and is refused, instead of being
// reported as an unknown commit to retry.
func TestAdminUserRoleSetReplayAfterAnonymizationErasureIsForbidden(t *testing.T) {
	f := newAdminRoleFixture(t)
	r := adminRoleRequest(t, "admin", "target", "assign-before-erasure", 1, []authorization.RoleID{"reader"}, nil)
	if _, err := f.service.AdminUserRoleSet(f.ctx, r); err != nil {
		t.Fatal("commit the role set", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM identity.user_role_assignment_updates WHERE tenant_id=$1 AND user_id='target'`, string(adminRoleTenant)); err != nil {
		t.Fatal(err)
	}
	// Before the target is anonymized, missing evidence stays an unknown commit.
	if _, err := f.service.AdminUserRoleSet(f.ctx, r); adminRoleKind(err) != authorization.AdminUserRoleSetUnknownCommit {
		t.Fatal("missing evidence of an active target was not unknown", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='anonymized' WHERE tenant_id=$1 AND user_id='target'`, string(adminRoleTenant)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := f.service.AdminUserRoleSet(f.ctx, r); adminRoleKind(err) != authorization.AdminUserRoleSetForbidden {
			t.Fatal("a replay after anonymization erased its evidence was not refused", err)
		}
	}
}
