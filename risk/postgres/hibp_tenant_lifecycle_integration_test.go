//go:build integration

package postgres

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	clock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

const (
	hibpTenantOperator     = "BgYGBgYGBgYGBgYGBgYGBg"
	hibpTenantControlPlane = "control-plane"
)

// hibpTenantLifecycle drives the kernel's own tenant disable/restore command,
// with the fixture's real audit and outbox contributors, instead of writing
// identity.tenant_authorities directly.
type hibpTenantLifecycle struct {
	pool     *database.Pool
	executor *kernel.TenantLifecycleExecutor
	tenant   identity.TenantID
}

func newHIBPTenantLifecycle(t *testing.T, ctx context.Context, pool *database.Pool, c HIBPCacheResetExecutorConfig, tenant identity.TenantID) *hibpTenantLifecycle {
	t.Helper()
	list, err := kernel.TenantLifecycleMigrationSource{Base: kernel.DirectoryAuthorityMigrationSource{
		Base: kernel.MigrationSource{}, Version: 69, GlobalAuthorityID: hibpTestGlobalAuthorityID, TenantIDs: []identity.TenantID{tenant},
	}, Version: 75}.Load(ctx)
	if err != nil || list[len(list)-1].Version() != 75 {
		t.Fatal("tenant lifecycle migration unavailable", err)
	}
	if _, err := pool.Raw().Exec(ctx, list[len(list)-1].UpSQL()); err != nil {
		t.Fatal("tenant lifecycle migration", err)
	}
	scope := authority.AuthorityScope{TenantID: hibpTenantControlPlane, PolicyNamespace: "tenant-operators", SubjectID: hibpTenantOperator}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.InitializeAuthority(ctx, tx, scope, time.Second); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: hibpTenantOperatorPolicy{tenant: tenant}}
	executor, err := kernel.NewTenantLifecycleExecutor(kernel.TenantLifecycleExecutorConfig{
		Pool: pool, Audit: c.Audit, Lifecycle: c.Lifecycle,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1,
			RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: policy, AdmissionPolicy: policy},
		ActorID: hibpTenantOperator, ActorTenantID: hibpTenantControlPlane, AuthorityNamespace: "tenant-operators",
		PolicyID: "tenant-lifecycle", RetentionPolicyVersion: 1,
	})
	if err != nil {
		t.Fatal("compose tenant lifecycle executor", err)
	}
	return &hibpTenantLifecycle{pool: pool, executor: executor, tenant: tenant}
}

// hibpTenantOperatorPolicy allows only the control-plane operator acting on
// the fixture tenant's identity.tenant resource.
type hibpTenantOperatorPolicy struct{ tenant identity.TenantID }

func (p hibpTenantOperatorPolicy) Decide(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	r := dc.Request
	out := authorization.Deny
	if dc.PolicyRevision == 9 && r.Tenant == hibpTenantControlPlane && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == hibpTenantOperator &&
		r.Resource.Type == kernel.TenantResource && r.Resource.ID == authorization.ResourceID(p.tenant) &&
		(r.Action == authorization.Action(identity.TenantDisableOperation().OperationID) || r.Action == authorization.Action(identity.TenantRestoreOperation().OperationID)) {
		out = authorization.Allow
	}
	return authorization.Decision{Outcome: out, Revision: dc.PolicyRevision}, nil
}

func hibpTenantOperatorCaller(op identity.FeatureOperation, tenant identity.TenantID) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: hibpTenantControlPlane,
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: hibpTenantOperator}, Action: authorization.Action(op.OperationID),
		Resource: authorization.Resource{Type: kernel.TenantResource, ID: authorization.ResourceID(tenant)}}}
}

// set disables or restores the tenant at its current version through the
// native command and fails unless the transition commits.
func (l *hibpTenantLifecycle) set(ctx context.Context, enabled bool) error {
	var text string
	if err := l.pool.Raw().QueryRow(ctx, `SELECT version::text FROM identity.tenant_authorities WHERE tenant_id=$1`, string(l.tenant)).Scan(&text); err != nil {
		return err
	}
	version, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return err
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return err
	}
	op, run := identity.TenantDisableOperation(), l.executor.Disable
	if enabled {
		op, run = identity.TenantRestoreOperation(), l.executor.Restore
	}
	result, err := run(ctx, kernel.TenantLifecycleRequest{CommandID: id, TenantID: l.tenant, ExpectedTenantVersion: version, ActorVersion: 1, Caller: hibpTenantOperatorCaller(op, l.tenant)})
	if err != nil {
		return err
	}
	if result.Outcome != identity.CommitOutcomeCommitted {
		return identity.UnavailableError{}
	}
	return nil
}
