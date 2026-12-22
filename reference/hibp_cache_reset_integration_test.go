//go:build integration

package reference_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	clock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	reference "github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Host policy is the controlled query/admission seam; actual service epoch,
// primary command/Work, required audit and canonical outbox are native owners.
type hibpCacheControlPolicy struct{ caller authorization.DecisionContext }

func (p hibpCacheControlPolicy) Decide(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	r, w := dc.Request, p.caller.Request
	out := authorization.Deny
	if dc.PolicyRevision == p.caller.PolicyRevision && r.Subject.ID == w.Subject.ID && r.Subject.Kind == w.Subject.Kind && r.Tenant == w.Tenant && r.Action == w.Action && r.Resource.Type == w.Resource.Type && r.Resource.ID == w.Resource.ID {
		out = authorization.Allow
	}
	return authorization.Decision{Outcome: out, Revision: p.caller.PolicyRevision}, nil
}

func hibpCacheControlFixture(t *testing.T, ctx context.Context) (*riskpg.HIBPCacheResetExecutor, *database.Pool, authority.AuthorityScope) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if err != nil || dsn == "" || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "hibp_cache_" + string(id)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(cleanup); err != nil {
			t.Error(err)
		}
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Error(err)
		}
		if _, err := admin.Exec(cleanup, "DROP ROLE IF EXISTS audit_writer,audit_reader,audit_retention"); err != nil {
			t.Error(err)
		}
		_ = admin.Close(cleanup)
	})
	cfg := riskpg.HIBPCacheResetAuthorityConfig{Schema: "hibp_cache", ConfigurationVersion: "configured-v1", PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", AuthorityNamespace: "hibp-cache-control-v1", ProfileID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "AgICAgICAgICAgICAgICAg", PolicyVersion: 3, MaximumDuration: time.Second}
	for _, source := range []migrations.Source{kernel.MigrationSource{}, riskpg.HIBPCacheResetMigrationSource{Schema: cfg.Schema, Version: 60}, riskpg.HIBPCacheResetProvisioningSource{Config: cfg, Version: 61}} {
		list, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range list {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, m.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("HIBP migration", m.Name(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The directory authority for the profile tenant, installed once per pool:
	// every HIBP executor built on this pool requires it.
	directory, err := kernel.DirectoryAuthorityMigrationSource{Base: kernel.MigrationSource{}, Version: 69, GlobalAuthorityID: hibpGlobalAuthorityID, TenantIDs: []identity.TenantID{cfg.TenantID}}.Load(ctx)
	if err != nil || len(directory) == 0 || directory[len(directory)-1].Version() != 69 {
		t.Fatal("directory authority migration unavailable", err)
	}
	if _, err := pool.Raw().Exec(ctx, directory[len(directory)-1].UpSQL()); err != nil {
		t.Fatal("directory authority migration", err)
	}
	m, err := authority.AuthoritySchemaMigration(62)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, m.Up); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal(err)
	}
	for _, source := range []fs.FS{auditpg.Migrations(), outboxpg.Migrations()} {
		entries, err := fs.ReadDir(source, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			content, err := fs.ReadFile(source, entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, strings.Split(string(content), "-- +migrations Down")[0]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_outbox")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(identityoutbox.CanonicalLifecycleMigrationSource{}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "BQUFBQUFBQUFBQUFBQUFBQ"}, Tenant: authorization.TenantID(cfg.TenantID), Action: authorization.Action(identity.HIBPCacheResetOperation().OperationID), Resource: authorization.Resource{Type: kernel.HIBPConfigurationResource, ID: authorization.ResourceID(cfg.ProfileID)}}}
	scope := authority.AuthorityScope{TenantID: caller.Request.Tenant, PolicyNamespace: cfg.AuthorityNamespace, SubjectID: caller.Request.Subject.ID}
	actorTx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.InitializeAuthority(ctx, actorTx, scope, time.Second); err != nil {
		_ = actorTx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := actorTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	native, err := riskpg.NewHIBPCacheResetAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: hibpCacheControlPolicy{caller}}
	exec, err := riskpg.NewHIBPCacheResetExecutor(riskpg.HIBPCacheResetExecutorConfig{Pool: pool, Authority: native, Audit: audits, Lifecycle: writer, Caller: caller, RetentionPolicyVersion: 1, GlobalAuthorityID: hibpGlobalAuthorityID, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: policy, AdmissionPolicy: policy}})
	if err != nil {
		t.Fatal(err)
	}
	return exec, pool, scope
}

func TestHIBPCacheLifecycleNativeCurrentStaleForeignAndOldFetch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	exec, pool, scope := hibpCacheControlFixture(t, ctx)
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	finishFetch := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(finishFetch)
	transport, _, _, cfg := configuredHIBPFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return
			}
		}
		fmt.Fprint(w, "00000000000000000000000000000000000:0\r\n")
	})
	owner, err := reference.NewHIBPCacheScreening(ctx, cfg, transport, clock.System{}, configuredHIBPPolicy(t, 24*time.Hour), exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		if err := owner.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	request := func() hibp.CheckRequest {
		r := configuredHIBPRequest(t)
		r.TenantID = "AgICAgICAgICAgICAgICAg"
		return r
	}
	// These synthetic provider requests exercise actual configured neutral
	// screening, not an authenticated password mutation/preauth proof. Durable
	// reset authority below is genuine native Work/audit/canonical outbox.
	oldRequest := request()
	type result struct {
		signal risk.Signal
		err    error
	}
	finished := make(chan result, 1)
	go func() { signal, err := owner.Assess(ctx, oldRequest); finished <- result{signal, err} }()
	joined := false
	t.Cleanup(func() {
		finishFetch()
		cancel()
		if !joined {
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Error("provider caller did not join")
			}
		}
	})
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("loopback original fetch did not start")
	}
	commit := func(expected uint64) identity.CommandID {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		command, err := exec.Prepare(ctx, id, expected)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := exec.Execute(ctx, command)
		if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("native reset", err)
		}
		return id
	}
	first := commit(1)
	if err := owner.ResetCache(ctx, first); err != nil {
		t.Fatal("current native reset", err)
	}
	finishFetch()
	select {
	case old := <-finished:
		joined = true
		if old.err == nil && old.signal.State == risk.SignalClean {
			t.Fatal("old fetch became current evidence")
		}
	case <-ctx.Done():
		t.Fatal("old fetch did not join")
	}
	warm := func(wantCalls int32) risk.Signal {
		signal, err := owner.Assess(ctx, request())
		if err != nil || signal.State != risk.SignalClean || calls.Load() != wantCalls {
			t.Fatal("configured cache state", err, calls.Load())
		}
		return signal
	}
	original := warm(2)
	if err := owner.ResetCache(ctx, first); err != nil {
		t.Fatal("duplicate native reset", err)
	}
	if got := warm(2); !got.ObservedAt.Equal(original.ObservedAt) {
		t.Fatal("duplicate reset renewed original provider observation")
	}
	foreign, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.ResetCache(ctx, foreign); err == nil {
		t.Fatal("foreign command cleared cache")
	}
	warm(2)
	second := commit(2)
	if err := owner.ResetCache(ctx, first); err == nil {
		t.Fatal("stale native reset cleared current cache")
	}
	warm(2)
	if err := owner.ResetCache(ctx, second); err != nil {
		t.Fatal(err)
	}
	warm(3)
	foreignRequest := request()
	foreignRequest.TenantID = "AwMDAwMDAwMDAwMDAwMDAw"
	if _, err := owner.Assess(ctx, foreignRequest); err == nil {
		t.Fatal("foreign tenant screened through selected cache")
	}
	warm(3)
	actorTx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.AdvanceAuthority(ctx, actorTx, scope, 1, time.Second); err != nil {
		_ = actorTx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := actorTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := owner.ResetCache(ctx, second); err == nil {
		t.Fatal("revoked actor epoch remained current reset authority")
	}
	warm(3)
	var durable int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_outbox_bindings WHERE canonical_event_id IS NOT NULL`).Scan(&durable); err != nil || durable != 2 {
		t.Fatal("exact canonical reset effect count", err, durable)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("selected lifecycle exhausted deadline")
	}
}
