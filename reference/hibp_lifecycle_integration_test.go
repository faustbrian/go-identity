//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	audit "github.com/faustbrian/go-audit"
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
	password "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	hibpLifecycleTenant  = "AgICAgICAgICAgICAgICAg"
	hibpLifecycleService = "BQUFBQUFBQUFBQUFBQUFBQ"
	hibpLifecycleGlobal  = "hibp-deployment"
)

// hibpLifecyclePolicy allows the one trusted service subject to run exactly
// the three native lifecycle operations for its tenant and policy revision.
type hibpLifecyclePolicy struct{}

func (hibpLifecyclePolicy) Decide(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	r := dc.Request
	resources := map[authorization.Action]authorization.ResourceType{
		authorization.Action(identity.HIBPCacheResetOperation().OperationID):          kernel.HIBPConfigurationResource,
		authorization.Action(identity.HIBPConfigurationChangeOperation().OperationID): kernel.HIBPConfigurationResource,
		authorization.Action(identity.RiskPolicyChangeOperation().OperationID):        kernel.RiskPolicyResource,
	}
	resource, known := resources[r.Action]
	out := authorization.Deny
	if dc.PolicyRevision == 3 && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == hibpLifecycleService && r.Tenant == hibpLifecycleTenant && known && r.Resource.Type == resource {
		out = authorization.Allow
	}
	return authorization.Decision{Outcome: out, Revision: 3}, nil
}

// hibpLifecycleDatabase creates one owned database with the kernel base and
// directory authority for the tenant, service epochs, protected audit,
// transactional outbox and canonical identity outbox prerequisites.
func hibpLifecycleDatabase(t *testing.T, ctx context.Context) *database.Pool {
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
	name := "hibp_lifecycle_" + string(id)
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
	kernelHistory, err := kernel.DirectoryAuthorityMigrationSource{Base: kernel.MigrationSource{}, Version: 50, GlobalAuthorityID: hibpLifecycleGlobal, TenantIDs: []identity.TenantID{hibpLifecycleTenant}}.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range kernelHistory {
		if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
			t.Fatal("kernel migration", m.Name(), err)
		}
	}
	m, err := authority.AuthoritySchemaMigration(51)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, m.Up); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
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
			if _, err := pool.Raw().Exec(ctx, strings.Split(string(content), "-- +migrations Down")[0]); err != nil {
				t.Fatal(err)
			}
		}
	}
	hibpLifecycleRun(t, ctx, pool, "identity_outbox", identityoutbox.CanonicalLifecycleMigrationSource{})
	return pool
}

func hibpLifecycleRun(t *testing.T, ctx context.Context, pool *database.Pool, namespace string, source migrations.Source) {
	t.Helper()
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	native, err := backend.ForNamespace(namespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, native)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("native migration history", namespace, err)
	}
	plan, err := runner.Plan(ctx)
	if err != nil || len(plan.Steps()) != 0 {
		t.Fatal("installed native history not ready", namespace, err)
	}
}

// The managed composition installs through the native runner, screens through
// the current configuration, risk policy and tenant directory, and its own
// configuration executor switches the screening Client.
func TestManagedHIBPLifecycleReferencePostgresTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool := hibpLifecycleDatabase(t, ctx)
	var calls atomic.Int32
	transport, _, _, current := configuredHIBPFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, "00000000000000000000000000000000000:0\r\n")
	})
	sink, err := auditpg.New(pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	current.Observation.Delivery = audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}
	next := current
	next.PolicyVersion, next.MaxCandidateBytes = "configured-v2", 64
	policyCurrent := configuredHIBPPolicy(t, 24*time.Hour)
	policyNext, err := policyCurrent.TightenAuthenticationLimit(9)
	if err != nil {
		t.Fatal(err)
	}
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x61}, 32), bytes.Repeat([]byte{0x62}, 32))
	if err != nil {
		t.Fatal(err)
	}
	query := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: hibpLifecyclePolicy{}}
	lifecycle := reference.ManagedHIBPLifecycle{
		Profile: riskpg.HIBPCacheResetAuthorityConfig{Schema: "hibp_cache", ConfigurationVersion: current.PolicyVersion, PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", AuthorityNamespace: "hibp-lifecycle", ProfileID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: hibpLifecycleTenant, PolicyVersion: 3, MaximumDuration: time.Second},
		Current: current, Next: next, ConfigurationGeneration: 1,
		Policy:                 riskpg.RiskPolicyChangeConfig{Schema: "hibp_cache", TenantID: hibpLifecycleTenant, RiskPolicyID: "BAQEBAQEBAQEBAQEBAQEBA", PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", PolicyVersion: 3, AuthorityNamespace: "hibp-risk-policy", MaximumDuration: 2 * time.Second, Current: policyCurrent, Next: policyNext, Generation: 1, DigestKeyReference: "existing-linkage-v1", DigestKeyGeneration: 1, EvidenceKeys: []risk.EvidenceKey{key}},
		GlobalAuthorityID:      hibpLifecycleGlobal,
		Caller:                 authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: hibpLifecycleService}, Tenant: hibpLifecycleTenant}},
		Coordinator:            kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: query, AdmissionPolicy: query},
		RetentionPolicyVersion: 1,
	}
	deps := reference.ReferenceDependencies{PostgreSQL: pool}
	for name, edit := range map[string]func(*reference.ManagedHIBPLifecycle){
		"relabeled-successor": func(l *reference.ManagedHIBPLifecycle) { l.Next.PolicyVersion = l.Current.PolicyVersion },
		"foreign-policy":      func(l *reference.ManagedHIBPLifecycle) { l.Policy.TenantID = "BgYGBgYGBgYGBgYGBgYGBg" },
		"user-caller":         func(l *reference.ManagedHIBPLifecycle) { l.Caller.Request.Subject.Kind = authorization.SubjectUser },
		"missing-directory":   func(l *reference.ManagedHIBPLifecycle) { l.GlobalAuthorityID = "" },
	} {
		invalid := lifecycle
		edit(&invalid)
		if controls, err := reference.NewManagedHIBPLifecycle(ctx, invalid, deps, transport, clock.System{}); err == nil || controls != nil {
			t.Fatal("invalid managed HIBP lifecycle composed", name)
		}
	}
	controls, err := reference.NewManagedHIBPLifecycle(ctx, lifecycle, deps, transport, clock.System{})
	if err != nil {
		t.Fatal("managed HIBP lifecycle", err)
	}
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), time.Second)
		defer done()
		if err := controls.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	if calls.Load() != 0 {
		t.Fatal("composition performed provider IO")
	}
	hibpLifecycleRun(t, ctx, pool, reference.ManagedHIBPLifecycleMigrationNamespace, controls.MigrationSource(lifecycle, reference.ManagedHIBPLifecycleVersions{Cache: 1, Provisioning: 2, Configuration: 3, Enrollment: 7, Policy: 8, PolicyProvisioning: 9}))
	for _, namespace := range []string{lifecycle.Profile.AuthorityNamespace, lifecycle.Policy.AuthorityNamespace} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := authority.InitializeAuthority(ctx, tx, authority.AuthorityScope{TenantID: hibpLifecycleTenant, PolicyNamespace: namespace, SubjectID: hibpLifecycleService}, time.Second); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	request := func(version, text string) hibp.CheckRequest {
		r := configuredHIBPRequest(t)
		r.TenantID, r.PolicyVersion = hibpLifecycleTenant, version
		candidate, err := password.NewSecret([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(candidate.Destroy)
		r.Candidate = candidate
		return r
	}
	setTenant := func(enabled bool) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.tenant_authorities SET enabled=$2,version=version+1 WHERE tenant_id=$1`, hibpLifecycleTenant, enabled); err != nil {
			t.Fatal(err)
		}
	}
	forbidden := func(err error) bool { return errors.As(err, &identity.ForbiddenError{}) }

	if signal, err := controls.Screening.Assess(ctx, request(current.PolicyVersion, "synthetic-lifecycle-enabled")); err != nil || signal.State != risk.SignalClean || calls.Load() != 1 {
		t.Fatal("enabled tenant screening denied", err)
	}
	setTenant(false)
	if signal, err := controls.Screening.Assess(ctx, request(current.PolicyVersion, "synthetic-lifecycle-disabled")); !forbidden(err) || signal != (risk.Signal{}) || calls.Load() != 1 {
		t.Fatal("disabled tenant screened or reached the provider", err)
	}
	setTenant(true)
	if signal, err := controls.Screening.Assess(ctx, request(current.PolicyVersion, "synthetic-lifecycle-restored")); err != nil || signal.State != risk.SignalClean || calls.Load() != 2 {
		t.Fatal("restored tenant screening denied", err)
	}

	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	change, err := controls.Configuration.Prepare(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := controls.Configuration.Execute(ctx, change); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("managed configuration change did not commit", err)
	}
	if signal, err := controls.Screening.Assess(ctx, request(current.PolicyVersion, "synthetic-lifecycle-retired")); err == nil || signal != (risk.Signal{}) {
		t.Fatal("retired configuration still screened")
	}
	if signal, err := controls.Screening.Assess(ctx, request(next.PolicyVersion, "synthetic-lifecycle-next")); err != nil || signal.State != risk.SignalClean || calls.Load() != 3 {
		t.Fatal("next configuration not selected", err)
	}
	// A flow that does not track versions screens through controls.Assess,
	// which fills the current configuration and risk-policy versions.
	stale := request(current.PolicyVersion, "synthetic-lifecycle-filled")
	stale.Attribution.PolicyVersion = 1
	if signal, err := controls.Assess(ctx, stale); err != nil || signal.State != risk.SignalClean || calls.Load() != 4 {
		t.Fatal("current-version screening denied", err)
	}
	foreign := request(current.PolicyVersion, "synthetic-lifecycle-foreign-policy")
	foreign.Attribution.PolicyID = "BgYGBgYGBgYGBgYGBgYGBg"
	if signal, err := controls.Assess(ctx, foreign); !errors.Is(err, hibp.ErrInvalidRequest) || signal != (risk.Signal{}) || calls.Load() != 4 {
		t.Fatal("attribution naming another policy was screened", err)
	}
	setTenant(false)
	if signal, err := controls.Assess(ctx, request(current.PolicyVersion, "synthetic-lifecycle-filled-disabled")); !forbidden(err) || signal != (risk.Signal{}) || calls.Load() != 4 {
		t.Fatal("current-version screening ignored tenant disablement", err)
	}
	setTenant(true)
	resetID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	reset, err := controls.NextCacheReset.Prepare(ctx, resetID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := controls.NextCacheReset.Execute(ctx, reset); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("managed cache reset under the next configuration did not commit", err)
	}
}
