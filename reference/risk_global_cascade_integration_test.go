//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
	riskvalkey "github.com/faustbrian/go-identity/risk/valkey"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// The identity/risk consumer of a real global compromise: the Reference
// checkpoints every configured velocity tenant through its activated native
// owner on actual PostgreSQL and TLS Valkey, stays pending while a tenant has
// no activation, and acknowledges exactly once when both checkpoints are in.
// Run with the testenv valkey-tls fixture.
func TestReferenceRiskGlobalCascadeAcknowledgesOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	f := newLiveStoresTopology(t, ctx, riskvalkey.TopologyReplicatedPrimary)
	for _, tenant := range []string{"tenant", "other"} {
		if store, err := f.stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
			t.Fatal("fresh fixture granted velocity admission without coverage", tenant)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, "UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'"); err != nil {
		t.Fatal("historical-origin fixture setup failed")
	}
	contract, advance := installReferenceRiskGlobalAuthority(t, ctx, f)
	scope := advance(identity.GlobalAuthorityCompromise, 1)
	wait(ctx, t, 6*time.Second)

	consumer, err := f.stores.RiskGlobalCascade(reference.RiskGlobalCascadeConfiguration{Contract: contract, RiskSchemas: []string{"risk_store"}, Freshness: time.Minute})
	if err != nil {
		t.Fatal("select the Reference identity/risk global consumer", err)
	}
	state := func() string {
		t.Helper()
		var s string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/risk'`, string(scope.CascadeID)).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	pending := func(name string) {
		t.Helper()
		if _, err := consumer.Acknowledge(ctx, riskpostgres.GlobalCompromiseCascade, scope); !errors.Is(err, riskpostgres.ErrGlobalCompromisePending) || state() != "pending" {
			t.Fatal("identity/risk acknowledged without every checkpoint", name, err)
		}
	}
	pending("no checkpoint")
	// Outage: no tenant has a current activation, so nothing is observed.
	var unavailable identity.UnavailableError
	if err := consumer.Checkpoint(ctx, riskpostgres.GlobalCompromiseCascade, scope); !errors.As(err, &unavailable) {
		t.Fatal("checkpoint observed an inactive velocity owner", err)
	}
	pending("outage")
	// One tenant recovers: its checkpoint records, the other still has none.
	// The inactive tenant sorts first, so the active one is attempted after
	// a failure.
	if _, err := f.stores.RecoverVelocity(ctx, "tenant"); err != nil {
		t.Fatal("recover the second-sorted tenant", err)
	}
	if err := consumer.Checkpoint(ctx, riskpostgres.GlobalCompromiseCascade, scope); !errors.As(err, &unavailable) {
		t.Fatal("checkpoint reported success with an inactive tenant", err)
	}
	var partial int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.global_compromise_checkpoints WHERE cascade_id=$1 AND tenant_id='tenant'`, string(scope.CascadeID)).Scan(&partial); err != nil || partial != 1 {
		t.Fatal("the active tenant's checkpoint was not recorded beside the inactive one", partial, err)
	}
	pending("one of two checkpoints")
	if _, err := f.stores.RecoverVelocity(ctx, "other"); err != nil {
		t.Fatal("recover the first-sorted tenant", err)
	}
	if err := consumer.Checkpoint(ctx, riskpostgres.GlobalCompromiseCascade, scope); err != nil {
		t.Fatal("checkpoint both activated tenants", err)
	}
	var checkpoints int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.global_compromise_checkpoints WHERE cascade_id=$1`, string(scope.CascadeID)).Scan(&checkpoints); err != nil || checkpoints != 2 {
		t.Fatal("both tenant checkpoints were not recorded", checkpoints, err)
	}
	ack, err := consumer.Acknowledge(ctx, riskpostgres.GlobalCompromiseCascade, scope)
	if err != nil || ack.AcknowledgedAt.IsZero() || state() != "applied" {
		t.Fatal("identity/risk did not acknowledge with both checkpoints", err)
	}
	replay, err := consumer.Acknowledge(ctx, riskpostgres.GlobalCompromiseCascade, scope)
	if err != nil || replay != ack {
		t.Fatal("acknowledgement replay changed the original", err)
	}
	// The logout consumer cannot close a compromise.
	var forbidden identity.ForbiddenError
	if _, err := consumer.Acknowledge(ctx, riskpostgres.GlobalLogoutCascade, scope); !errors.As(err, &forbidden) {
		t.Fatal("logout acknowledgement accepted a compromise cascade", err)
	}
}

// A logout cascade closes through the same Reference consumer, and Close
// drains an in-flight acknowledgement before refusing every later call.
func TestReferenceRiskGlobalLogoutCascadeAndClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	f := newLiveStoresTopology(t, ctx, riskvalkey.TopologyReplicatedPrimary)
	for _, tenant := range []string{"tenant", "other"} {
		if store, err := f.stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
			t.Fatal("fresh fixture granted velocity admission without coverage", tenant)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, "UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'"); err != nil {
		t.Fatal("historical-origin fixture setup failed")
	}
	contract, advance := installReferenceRiskGlobalAuthority(t, ctx, f)
	logout := advance(identity.GlobalAuthorityLogout, 1)
	compromise := advance(identity.GlobalAuthorityCompromise, 2)
	wait(ctx, t, 6*time.Second)
	consumer, err := f.stores.RiskGlobalCascade(reference.RiskGlobalCascadeConfiguration{Contract: contract, RiskSchemas: []string{"risk_store"}, Freshness: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"tenant", "other"} {
		if _, err := f.stores.RecoverVelocity(ctx, tenant); err != nil {
			t.Fatal("recover", tenant, err)
		}
	}
	if err := consumer.Checkpoint(ctx, riskpostgres.GlobalLogoutCascade, logout); err != nil {
		t.Fatal("checkpoint the logout cascade", err)
	}
	var forbidden identity.ForbiddenError
	if _, err := consumer.Acknowledge(ctx, riskpostgres.GlobalCompromiseCascade, logout); !errors.As(err, &forbidden) {
		t.Fatal("compromise acknowledgement accepted a logout cascade", err)
	}
	ack, err := consumer.Acknowledge(ctx, riskpostgres.GlobalLogoutCascade, logout)
	if err != nil || ack.AcknowledgedAt.IsZero() {
		t.Fatal("identity/risk did not acknowledge the logout cascade", err)
	}
	if replay, err := consumer.Acknowledge(ctx, riskpostgres.GlobalLogoutCascade, logout); err != nil || replay != ack {
		t.Fatal("logout acknowledgement replay changed the original", err)
	}

	// Hold the compromise's identity/risk consumer row so an acknowledgement
	// is in flight when the store set closes.
	hold, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback(context.Background())
	var holder int32
	if err := hold.QueryRow(ctx, `SELECT pg_backend_pid() FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/risk' FOR UPDATE`, string(compromise.CascadeID)).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	inFlight := make(chan error, 1)
	go func() {
		_, err := consumer.Acknowledge(ctx, riskpostgres.GlobalCompromiseCascade, compromise)
		inFlight <- err
	}()
	waitForReferenceLockWait(t, ctx, f, holder)
	closing, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	if err := f.stores.Close(closing); err != nil {
		t.Fatal("close did not drain the in-flight acknowledgement", err)
	}
	drained := time.NewTimer(2 * time.Second)
	defer drained.Stop()
	select {
	case err := <-inFlight:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("the in-flight acknowledgement was not cancelled by Close", err)
		}
	case <-drained.C:
		t.Fatal("the in-flight acknowledgement did not finish after Close")
	}
	var unavailable identity.UnavailableError
	if err := consumer.Checkpoint(ctx, riskpostgres.GlobalCompromiseCascade, compromise); !errors.As(err, &unavailable) {
		t.Fatal("checkpoint after Close", err)
	}
	if _, err := consumer.Acknowledge(ctx, riskpostgres.GlobalCompromiseCascade, compromise); !errors.As(err, &unavailable) {
		t.Fatal("acknowledgement after Close", err)
	}
}

// waitForReferenceLockWait returns once a backend is blocked by holder.
func waitForReferenceLockWait(t *testing.T, ctx context.Context, f liveStores, holder int32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_catalog.pg_blocking_pids(pid)))`, holder).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			t.Fatal(ctx.Err())
		case <-timer.C:
		}
	}
	t.Fatal("the acknowledgement never waited on the held consumer row")
}

// installReferenceRiskGlobalAuthority installs the kernel global cascade with
// the identity/risk consumer and the risk checkpoint table on the fixture's
// primary, and returns an advance that commits one real global cascade through
// the native kernel service.
func installReferenceRiskGlobalAuthority(t *testing.T, ctx context.Context, f liveStores) (kernel.StatusConsumerContract, func(identity.GlobalAuthorityAdvanceReason, uint64) kernel.RiskGlobalConsumerScope) {
	t.Helper()
	const control identity.TenantID = "reference-control-plane"
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := f.pool.Raw().Exec(bounded, `DO $$
DECLARE owned_role text;
BEGIN
  FOREACH owned_role IN ARRAY ARRAY['audit_writer','audit_reader','audit_retention'] LOOP
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = owned_role) THEN
      EXECUTE format('DROP OWNED BY %I', owned_role);
      EXECUTE format('DROP ROLE %I', owned_role);
    END IF;
  END LOOP;
END $$`); err != nil {
			t.Error("audit role cleanup", err)
		}
	})
	if _, err := f.pool.Raw().Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal("audit roles", err)
	}
	base, err := (kernel.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	directory := kernel.DirectoryAuthorityMigrationSource{Base: kernel.MigrationSource{}, Version: 1490, GlobalAuthorityID: "reference-deployment", TenantIDs: []identity.TenantID{control}}
	cascade, err := (kernel.GlobalAuthorityCascadeMigrationSource{Base: directory, Version: 1500}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	actorSchema, err := authoritypg.AuthoritySchemaMigration(91)
	if err != nil {
		t.Fatal(err)
	}
	var statements []string
	for _, m := range cascade[len(base):] {
		statements = append(statements, m.UpSQL())
	}
	statements = append(statements, actorSchema.Up)
	for _, source := range []migrations.Source{
		kernel.OAuthProxyGlobalConsumerMigrationSource{Version: 1501}, kernel.RiskGlobalConsumerMigrationSource{Version: 1502},
		riskpostgres.GlobalCompromiseCheckpointMigrationSource{Schema: "risk_store", Version: 1},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range history {
			statements = append(statements, m.UpSQL())
		}
	}
	for _, sql := range statements {
		if _, err := f.pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal("install the global cascade and identity/risk consumer", err)
		}
	}
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []struct {
		namespace string
		source    migrations.Source
	}{
		{"audit", referenceVelocityFiles(t, auditpg.Migrations())},
		{"outbox", referenceVelocityFiles(t, outboxpg.Migrations())},
		{"identity_outbox", identityoutbox.CanonicalLifecycleMigrationSource{}},
	} {
		native, err := backend.ForNamespace(owner.namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(owner.source, native)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("native contributor history", owner.namespace, err)
		}
	}
	bootstrap, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bootstrap.Rollback(ctx)
	if _, err := authoritypg.InitializeAuthority(ctx, bootstrap, authoritypg.AuthorityScope{TenantID: authorization.TenantID(control), PolicyNamespace: "reference-deployment-operators", SubjectID: "reference-deployment-operator"}, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	repo, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, audits, lifecycle})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, id := range kernel.GlobalAuthorityAdvanceConsumers() {
		contracts[id] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("reference-risk-global:" + id))}
	}
	policy := referenceDeploymentAuthorityPolicy{partition: authorization.TenantID(control), actor: "reference-deployment-operator", authority: "reference-deployment"}
	service, err := kernel.NewGlobalAuthorityAdvanceService(coordinator, repo, kernel.GlobalAuthorityAdvanceServiceConfig{
		ControlPlaneTenantID: control, GlobalAuthorityID: "reference-deployment", ActorID: "reference-deployment-operator", ActorPolicyNamespace: "reference-deployment-operators",
		PolicyID: "reference-risk-global", Policy: kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: policy}, RetentionPolicyVersion: 1, ConsumerContracts: contracts,
	})
	if err != nil {
		t.Fatal(err)
	}
	return contracts["identity/risk"], func(reason identity.GlobalAuthorityAdvanceReason, expected uint64) kernel.RiskGlobalConsumerScope {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		result, err := service.Advance(ctx, kernel.GlobalAuthorityAdvanceRequest{CommandID: command, ExpectedGlobalVersion: expected, ActorVersion: 1, Reason: reason,
			Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: policy.partition, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: policy.actor}, Action: identity.GlobalAuthorityAdvanceOperation, Resource: authorization.Resource{Type: "identity.deployment-authority", ID: policy.authority}}},
		})
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.GlobalAuthorityAdvance == nil {
			t.Fatal("original global cascade did not commit", reason, err)
		}
		return kernel.RiskGlobalConsumerScope{AuthorityID: "reference-deployment", CascadeID: result.GlobalAuthorityAdvance.CascadeID, SourceCommandID: command}
	}
}
