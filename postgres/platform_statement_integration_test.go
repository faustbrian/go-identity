//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

const platformControlPlane = identity.TenantID("control-plane")

// platformBootstrapSecret is the fixture's one-time bootstrap capability.
const platformBootstrapSecret = "bootstrap-secret-0123456789"

// platformPolicy allows platform statement actions for listed actors in the
// control-plane tenant on the identity.platform resource type. before runs
// once, inside the first decision, after the revision was read.
type platformPolicy struct {
	admins map[authorization.SubjectID]bool
	before func()
}

func (p *platformPolicy) Decide(_ context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if p.before != nil {
		before := p.before
		p.before = nil
		before()
	}
	allow := strings.HasPrefix(string(d.Request.Action), "identity.platform.") && d.Request.Tenant == authorization.TenantID(platformControlPlane) && d.Request.Resource.Type == platformResourceType && p.admins[d.Request.Subject.ID]
	outcome := authorization.Deny
	if allow {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
}

type platformReceiptPolicy struct{}

func (platformReceiptPolicy) Decide(_ context.Context, d authzv3.DecisionContext) (authzv3.Decision, error) {
	drain := d.Request.Action == platformDrainAction && d.Request.Resource.Type == "identity.user"
	if strings.HasPrefix(string(d.Request.Action), "identity.platform.") && d.Request.Resource.Type == platformResourceType || drain {
		return authzv3.Decision{Outcome: authzv3.Allow, Revision: d.PolicyRevision}, nil
	}
	return authzv3.Decision{Outcome: authzv3.Deny, Revision: d.PolicyRevision}, nil
}

type platformStatementFixture struct {
	ctx     context.Context
	pool    *database.Pool
	catalog *PlatformCatalog
	service *PlatformCatalogService
	setup   *PlatformCatalogSetup
	// repository is the kernel repository the owners share.
	repository *Repository
	policy     *platformPolicy
	log        *bytes.Buffer
}

// withReceipts returns a service like f.service whose receipt policy is
// receipts.
func (f *platformStatementFixture) withReceipts(t *testing.T, receipts authzv3.Service) *PlatformCatalogService {
	t.Helper()
	policy := CommandQueryPolicy{Authorization: receipts, Clock: clock.System{}, PolicyVersion: 9}
	service, err := NewPlatformCatalogService(f.pool, f.repository, PlatformCatalogServiceConfig{
		Coordinator: CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 5 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &policy, AdmissionPolicy: &policy},
		Audit:       &anonymousCreationAuditPhase{}, Lifecycle: &recoveryLifecyclePhase{}, Policy: f.policy, Catalog: f.catalog,
		ControlPlaneTenantID: platformControlPlane, PolicyID: "identity-platform", AuditRetentionVersion: 1, KeyAuthority: [32]byte{9}, Clock: clock.System{}, SecurityLog: slog.New(slog.NewJSONHandler(f.log, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func newPlatformStatementFixture(t *testing.T) *platformStatementFixture {
	t.Helper()
	return newPlatformFixture(t, true)
}

// newPlatformFixture prepares the kernel, the platform migrations and the
// control-plane users; initialize seeds the catalog through a bare Work.
func newPlatformFixture(t *testing.T, initialize bool) *platformStatementFixture {
	t.Helper()
	ctx, pool, repository := anonymousKernelDatabase(t)
	for _, source := range []interface {
		Load(context.Context) ([]migrations.Migration, error)
	}{
		AdminRoleAssignmentMigrationSource{Base: MigrationSource{}, Version: 49},
		PlatformCatalogMigrationSource{Base: MigrationSource{}, Version: 50},
		PlatformDeletionMigrationSource{Base: MigrationSource{}, Version: 52},
		PlatformBootstrapMigrationSource{Base: MigrationSource{}, Version: 53},
		PlatformDeletionCancelMigrationSource{Base: PlatformDeletionMigrationSource{Base: MigrationSource{}, Version: 52}, Version: 54},
		PlatformRoleImpactMigrationSource{Base: MigrationSource{}, Version: 51},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
			t.Fatal("platform migration", err)
		}
	}
	for _, user := range []string{"root", "reader", "suspended"} {
		status := "active"
		if user == "suspended" {
			status = "suspended"
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,$3,1)`, string(platformControlPlane), user, status); err != nil {
			t.Fatal(err)
		}
	}
	catalog, err := NewPlatformCatalog(pool, PlatformCatalogConfig{GlobalAuthorityID: "deployment-a", MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if initialize {
		if err := platformWork(t, ctx, pool, func(w Work) error { _, err := catalog.InitializePlatformCatalog(ctx, w); return err }); err != nil {
			t.Fatal("initialize", err)
		}
	}
	policy := &platformPolicy{admins: map[authorization.SubjectID]bool{"root": true, "suspended": true, "ghost": true}}
	receipts := CommandQueryPolicy{Authorization: platformReceiptPolicy{}, Clock: clock.System{}, PolicyVersion: 9}
	log := &bytes.Buffer{}
	service, err := NewPlatformCatalogService(pool, repository, PlatformCatalogServiceConfig{
		Coordinator: CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 5 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &receipts, AdmissionPolicy: &receipts},
		Audit:       &anonymousCreationAuditPhase{}, Lifecycle: &recoveryLifecyclePhase{}, Policy: policy, Catalog: catalog,
		ControlPlaneTenantID: platformControlPlane, PolicyID: "identity-platform", AuditRetentionVersion: 1, KeyAuthority: [32]byte{9}, Clock: clock.System{}, SecurityLog: slog.New(slog.NewJSONHandler(log, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	setup, err := NewPlatformCatalogSetup(pool, repository, PlatformCatalogSetupConfig{
		Coordinator: CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 5 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &receipts, AdmissionPolicy: &receipts},
		Audit:       &anonymousCreationAuditPhase{}, Lifecycle: &recoveryLifecyclePhase{}, Catalog: catalog,
		ControlPlaneTenantID: platformControlPlane, PolicyID: "identity-platform", AuditRetentionVersion: 1, KeyAuthority: [32]byte{9}, Clock: clock.System{},
		BootstrapCapability: sha256.Sum256([]byte(platformBootstrapSecret)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &platformStatementFixture{ctx: ctx, pool: pool, catalog: catalog, service: service, setup: setup, repository: repository, policy: policy, log: log}
}

func platformKey(t *testing.T, key string) authorization.IdempotencyKey {
	t.Helper()
	k, err := authorization.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func platformActor(id string) authorization.Subject {
	return authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(id)}
}

func platformBody(action string, conditions ...authorization.Condition) authorization.PermissionStatement {
	return authorization.PermissionStatement{ResourceType: "billing.invoice", Action: authorization.Action(action), Conditions: conditions}
}

func (f *platformStatementFixture) create(t *testing.T, actor, key, action string) (PlatformStatementCreateResult, error) {
	t.Helper()
	return f.service.CreatePermissionStatement(f.ctx, PlatformStatementCreateRequest{IdempotencyKey: platformKey(t, key), Actor: platformActor(actor), Statement: platformBody(action)})
}

// storedDigest recomputes the digest from storage and returns it with the
// stored snapshot.
func (f *platformStatementFixture) storedDigest(t *testing.T) ([32]byte, PlatformCatalogSnapshot) {
	t.Helper()
	snapshot, err := f.catalog.Snapshot(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var recomputed [32]byte
	if err := platformWork(t, f.ctx, f.pool, func(w Work) error {
		state, err := loadPlatformCatalogState(f.ctx, w, "deployment-a")
		if err != nil {
			return err
		}
		recomputed, err = platformCatalogDigest("deployment-a", uint64(snapshot.PolicyVersion), state.statements, state.roles)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return recomputed, snapshot
}

func (f *platformStatementFixture) versions(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.platform_policy_versions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPlatformStatementCreateCommitsAndReplays(t *testing.T) {
	f := newPlatformStatementFixture(t)
	out, err := f.create(t, "root", "create-read", "invoice.read")
	if err != nil || out.PolicyVersion != 2 || out.Statement.Version != 1 || out.Statement.Validate() != nil || out.Statement.Statement.Action != "invoice.read" {
		t.Fatal("created statement", out, err)
	}
	for _, action := range platformBuiltinActions {
		if out.Statement.StatementID == platformBuiltinStatementID(action) {
			t.Fatal("created statement took a built-in ID")
		}
	}
	recomputed, snapshot := f.storedDigest(t)
	if snapshot.PolicyVersion != 2 || snapshot.StatementCount != len(platformBuiltinActions)+1 || snapshot.RoleCount != 1 || recomputed != snapshot.Digest {
		t.Fatal("catalog advance or digest", snapshot)
	}
	// The command itself advanced the catalog; a same-key retry replays the
	// original result at its bound version.
	if again, err := f.create(t, "root", "create-read", "invoice.read"); err != nil || !reflect.DeepEqual(again, out) {
		t.Fatal("same key retry changed the outcome", again, err)
	}
	if _, err := f.create(t, "root", "create-read", "invoice.write"); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("same key with another body executed", err)
	}
	second, err := f.create(t, "root", "create-write", "invoice.write")
	if err != nil || second.PolicyVersion != 3 || second.Statement.StatementID == out.Statement.StatementID {
		t.Fatal("second create", second, err)
	}
	if _, err := f.service.CreatePermissionStatement(f.ctx, PlatformStatementCreateRequest{IdempotencyKey: platformKey(t, "chosen-id"), Actor: platformActor("root"), Statement: authorization.PermissionStatement{PermissionID: "AAAAAAAAAAAAAAAAAAAAAQ", ResourceType: "x", Action: "y"}}); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("caller-chosen statement ID admitted", err)
	}
	if _, err := f.service.CreatePermissionStatement(f.ctx, PlatformStatementCreateRequest{IdempotencyKey: platformKey(t, "invalid"), Actor: platformActor("root"), Statement: authorization.PermissionStatement{Action: "y"}}); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("invalid statement admitted", err)
	}
	if f.versions(t) != 3 {
		t.Fatal("refused creates wrote policy versions", f.versions(t))
	}
}

func TestPlatformStatementUpdateFencesVersionAndReportsRoles(t *testing.T) {
	f := newPlatformStatementFixture(t)
	created, err := f.create(t, "root", "create", "invoice.read")
	if err != nil {
		t.Fatal(err)
	}
	id := created.Statement.StatementID
	// Bind the statement to a role at version 3, as a role owner would.
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	advancePlatformRevision(t, f.ctx, tx, 3)
	for _, sql := range []string{
		`INSERT INTO identity.platform_roles(global_authority_id,role_id,version,name,builtin,retiring) VALUES('deployment-a','billing.reader',1,'Billing reader',false,false)`,
		`INSERT INTO identity.platform_role_versions(global_authority_id,role_id,version,policy_version,name,statement_ids,retiring) VALUES('deployment-a','billing.reader',1,3,'Billing reader',jsonb_build_array($1::text),false)`,
		`INSERT INTO identity.platform_role_statements(global_authority_id,role_id,statement_id) VALUES('deployment-a','billing.reader',$1)`,
	} {
		args := []any{}
		if strings.Contains(sql, "$1") {
			args = append(args, string(id))
		}
		if _, err := tx.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	update := func(key string, expected uint64, replacement authorization.PermissionStatement) (PlatformStatementUpdateResult, error) {
		return f.service.UpdatePermissionStatement(f.ctx, PlatformStatementUpdateRequest{IdempotencyKey: platformKey(t, key), Actor: platformActor("root"), StatementID: id, ExpectedVersion: expected, Replacement: replacement})
	}
	mfa := authorization.Condition{Attribute: "subject.mfa", Operator: authorization.ConditionOperatorEqual, Value: authorization.BoolValue(true)}
	out, err := update("narrow", 1, platformBody("invoice.read", mfa))
	if err != nil || out.Statement.Version != 2 || out.PolicyVersion != 4 || !slices.Equal(out.AffectedRoles, []authorization.RoleID{"billing.reader"}) || len(out.Statement.Statement.Conditions) != 1 {
		t.Fatal("update", out, err)
	}
	recomputed, snapshot := f.storedDigest(t)
	if snapshot.PolicyVersion != 4 || recomputed != snapshot.Digest {
		t.Fatal("update digest", snapshot)
	}
	if again, err := update("narrow", 1, platformBody("invoice.read", mfa)); err != nil || !reflect.DeepEqual(again, out) {
		t.Fatal("same key retry changed the outcome", again, err)
	}
	if _, err := update("stale", 1, platformBody("invoice.write")); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("stale expected version admitted", err)
	}
	builtin := platformBuiltinStatementID("identity.platform.role.create")
	if _, err := f.service.UpdatePermissionStatement(f.ctx, PlatformStatementUpdateRequest{IdempotencyKey: platformKey(t, "builtin"), Actor: platformActor("root"), StatementID: builtin, ExpectedVersion: 1, Replacement: platformBody("anything")}); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("built-in statement updated", err)
	}
	if _, err := f.service.UpdatePermissionStatement(f.ctx, PlatformStatementUpdateRequest{IdempotencyKey: platformKey(t, "unknown"), Actor: platformActor("root"), StatementID: "AAAAAAAAAAAAAAAAAAAAAQ", ExpectedVersion: 1, Replacement: platformBody("anything")}); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("unknown statement accepted", err)
	}
	mismatch := platformBody("anything")
	mismatch.PermissionID = authorization.PermissionID(builtin)
	if _, err := update("mismatch", 2, mismatch); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("replacement with another ID accepted", err)
	}
	if f.versions(t) != 4 {
		t.Fatal("refused updates wrote policy versions", f.versions(t))
	}
}

func TestPlatformStatementDeniesUnauthorizedAndInactiveActors(t *testing.T) {
	f := newPlatformStatementFixture(t)
	for name, actor := range map[string]string{"policy": "reader", "inactive_actor": "suspended"} {
		f.log.Reset()
		for attempt := range 2 {
			if _, err := f.create(t, actor, "deny-"+actor, "invoice.read"); !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("unauthorized create admitted", name, attempt, err)
			}
		}
		if !strings.Contains(f.log.String(), `"reason":"`+name+`"`) || !strings.Contains(f.log.String(), `"actor_id":"`+actor+`"`) || strings.Contains(f.log.String(), "invoice.read") {
			t.Fatal("denial log", name, f.log.String())
		}
	}
	// An allowed subject that is not a control-plane user is refused too.
	if _, err := f.create(t, "ghost", "ghost", "invoice.read"); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("non-user actor admitted", err)
	}
	if f.versions(t) != 1 {
		t.Fatal("denials wrote policy versions", f.versions(t))
	}
}

func TestPlatformStatementRejectsCatalogMovedAfterDecision(t *testing.T) {
	f := newPlatformStatementFixture(t)
	f.policy.before = func() {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		advancePlatformRevision(t, f.ctx, tx, 2)
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	for attempt := range 2 {
		if _, err := f.create(t, "root", "moved", "invoice.read"); !errors.As(err, new(identity.ConflictError)) || !errors.Is(err, ErrPlatformCatalogMoved) {
			t.Fatal("create decided at a moved revision committed", attempt, err)
		}
	}
	var created int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.platform_statements WHERE NOT builtin`).Scan(&created); err != nil || created != 0 || f.versions(t) != 2 {
		t.Fatal("moved create wrote", created, err)
	}
	if out, err := f.create(t, "root", "fresh", "invoice.read"); err != nil || out.PolicyVersion != 3 {
		t.Fatal("new key at the current revision", out, err)
	}
}

func TestPlatformStatementRechecksActorUnderItsLock(t *testing.T) {
	for name, change := range map[string]struct {
		sql       string
		forbidden bool
	}{
		// The actor was suspended after its preflight read.
		"suspended": {sql: `UPDATE identity.users SET status='suspended',version=version+1 WHERE tenant_id=$1 AND user_id='root'`, forbidden: true},
		// The actor's authority moved, for example a role change.
		"authority-advanced": {sql: `UPDATE identity.users SET authority_version=authority_version+1,version=version+1 WHERE tenant_id=$1 AND user_id='root'`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPlatformStatementFixture(t)
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(f.ctx)
			if _, err := tx.Exec(f.ctx, change.sql, string(platformControlPlane)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := f.create(t, "root", "while-changed", "invoice.read")
				done <- err
			}()
			// The create passed its preflight against the committed row and now
			// waits for the actor's row lock that the change holds.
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
					t.Fatal("create never waited for the actor lock")
				}
				time.Sleep(20 * time.Millisecond)
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			first := <-done
			if change.forbidden {
				if !errors.As(first, new(identity.ForbiddenError)) {
					t.Fatal("suspended actor changed the catalog", first)
				}
				if _, err := f.create(t, "root", "while-changed", "invoice.read"); !errors.As(err, new(identity.ForbiddenError)) {
					t.Fatal("same-key retry after an in-Work denial changed shape", err)
				}
			} else if !errors.As(first, new(identity.ConflictError)) || !errors.Is(first, ErrPlatformActorMoved) {
				t.Fatal("actor authority moved after preflight was not a distinct conflict", first)
			}
			if f.versions(t) != 1 {
				t.Fatal("refused create advanced the catalog", f.versions(t))
			}
		})
	}
}

// TestPlatformStatementFencesActorDemotedDuringDecision commits a demotion
// between the actor read and the policy decision: the decision may have used
// the old authority, so the Work must refuse it.
func TestPlatformStatementFencesActorDemotedDuringDecision(t *testing.T) {
	f := newPlatformStatementFixture(t)
	f.policy.before = func() {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET authority_version=authority_version+1,version=version+1 WHERE tenant_id=$1 AND user_id='root'`, string(platformControlPlane)); err != nil {
			t.Fatal(err)
		}
	}
	for attempt := range 2 {
		if _, err := f.create(t, "root", "demoted", "invoice.read"); !errors.As(err, new(identity.ConflictError)) || !errors.Is(err, ErrPlatformActorMoved) {
			t.Fatal("create decided before a demotion committed", attempt, err)
		}
	}
	if f.versions(t) != 1 {
		t.Fatal("demoted create advanced the catalog", f.versions(t))
	}
	if out, err := f.create(t, "root", "after-demotion", "invoice.read"); err != nil || out.PolicyVersion != 2 {
		t.Fatal("new key with the current authority", out, err)
	}
}

func TestPlatformStatementAcceptsBodiesPastAFeatureField(t *testing.T) {
	f := newPlatformStatementFixture(t)
	large := func(size int, attributes ...string) authorization.PermissionStatement {
		body := platformBody("invoice.read")
		for _, attribute := range attributes {
			body.Conditions = append(body.Conditions, authorization.Condition{Attribute: authorization.AttributeName(attribute), Operator: authorization.ConditionOperatorEqual, Value: authorization.StringValue(strings.Repeat("x", size))})
		}
		return body
	}
	request := PlatformStatementCreateRequest{IdempotencyKey: platformKey(t, "large"), Actor: platformActor("root"), Statement: large(4000, "a", "b", "c")}
	out, err := f.service.CreatePermissionStatement(f.ctx, request)
	if err != nil || len(out.Statement.Statement.Conditions) != 3 {
		t.Fatal("12 KiB statement refused", err)
	}
	if again, err := f.service.CreatePermissionStatement(f.ctx, request); err != nil || !reflect.DeepEqual(again, out) {
		t.Fatal("same key retry of a large body changed the outcome", err)
	}
	request.Statement = large(4001, "a", "b", "c")
	if _, err := f.service.CreatePermissionStatement(f.ctx, request); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("same key with a body differing past 8 KiB executed", err)
	}
	if _, err := f.service.CreatePermissionStatement(f.ctx, PlatformStatementCreateRequest{IdempotencyKey: platformKey(t, "too-large"), Actor: platformActor("root"), Statement: large(40000, "a", "b")}); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("body past 64 KiB admitted", err)
	}
}

// TestPlatformStatementInWorkOutageStaysUnavailable injects a storage failure
// inside the Work. The command is journaled as not committed, so both the
// first call and a same-key retry report Unavailable, never an unknown commit.
func TestPlatformStatementInWorkOutageStaysUnavailable(t *testing.T) {
	f := newPlatformStatementFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.platform_test_outage() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected outage'; END $$;
CREATE TRIGGER platform_test_outage BEFORE INSERT ON identity.platform_statement_versions FOR EACH ROW EXECUTE FUNCTION public.platform_test_outage();`); err != nil {
		t.Fatal(err)
	}
	for attempt := range 2 {
		_, err := f.create(t, "root", "outage", "invoice.read")
		if !errors.As(err, new(identity.UnavailableError)) || errors.As(err, new(identity.UnknownCommitError)) {
			t.Fatalf("attempt %d: in-Work outage reported as %T %v", attempt, err, err)
		}
	}
	if f.versions(t) != 1 {
		t.Fatal("outage advanced the catalog", f.versions(t))
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER platform_test_outage ON identity.platform_statement_versions`); err != nil {
		t.Fatal(err)
	}
	if out, err := f.create(t, "root", "after-outage", "invoice.read"); err != nil || out.PolicyVersion != 2 {
		t.Fatal("create after the outage", out, err)
	}
}
