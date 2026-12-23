//go:build integration

package postgres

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
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

type globalOperatorPolicy struct{}

func (globalOperatorPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	return authorization.Decision{Outcome: authorization.Allow, Revision: c.PolicyRevision}, nil
}

type globalCascadeFixture struct {
	ctx        context.Context
	config     VelocityJournalConfig
	journal    VelocityJournal
	contract   kernel.StatusConsumerContract
	reconciler *GlobalCompromiseReconciler
	scope      kernel.RiskGlobalConsumerScope
	tenant     string
	healthy    VelocityHealthy
	activation velocityActivationCase
}

// newGlobalCascadeFixture commits one real global-authority advance through
// the native kernel service on the same primary as one healthy velocity epoch.
func newGlobalCascadeFixture(t *testing.T, reason identity.GlobalAuthorityAdvanceReason) globalCascadeFixture {
	t.Helper()
	ctx, config, _, _ := velocityUnavailableAuditFixture(t)
	installPublicationLifecycle(t, ctx, config)
	pool := config.Pool
	tenantID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	tenant := string(tenantID)
	const control identity.TenantID = "control-plane"
	directory := kernel.DirectoryAuthorityMigrationSource{Base: kernel.MigrationSource{}, Version: 90, GlobalAuthorityID: "deployment-a", TenantIDs: []identity.TenantID{control}}
	base, err := (kernel.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := (kernel.GlobalAuthorityCascadeMigrationSource{Base: directory, Version: 91}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	actorSchema, err := authoritypg.AuthoritySchemaMigration(92)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := (kernel.OAuthProxyGlobalConsumerMigrationSource{Version: 93}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := (kernel.RiskGlobalConsumerMigrationSource{Version: 95}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkpoints, err := (GlobalCompromiseCheckpointMigrationSource{Schema: "risk_store", Version: 1}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var statements []string
	for _, m := range cascade[len(base):] {
		statements = append(statements, m.UpSQL())
	}
	statements = append(statements, actorSchema.Up)
	for _, m := range append(append(proxy, risk...), checkpoints...) {
		statements = append(statements, m.UpSQL())
	}
	for _, sql := range statements {
		if _, err := pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal("install global cascade fixture", err)
		}
	}
	bootstrap, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authoritypg.InitializeAuthority(ctx, bootstrap, authoritypg.AuthorityScope{TenantID: authorization.TenantID(control), PolicyNamespace: "global-operators", SubjectID: "global-operator"}, time.Second); err != nil {
		_ = bootstrap.Rollback(ctx)
		t.Fatal(err)
	}
	if err := bootstrap.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	repository, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: 2 * time.Second})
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
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, audits, lifecycle})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, id := range kernel.GlobalAuthorityAdvanceConsumers() {
		contracts[id] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("risk-global-test:" + id))}
	}
	service, err := kernel.NewGlobalAuthorityAdvanceService(coordinator, repository, kernel.GlobalAuthorityAdvanceServiceConfig{
		ControlPlaneTenantID: control, GlobalAuthorityID: "deployment-a", ActorID: "global-operator", ActorPolicyNamespace: "global-operators",
		PolicyID: "risk-global-operator", Policy: kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: globalOperatorPolicy{}, PolicyVersion: 9},
		RetentionPolicyVersion: 1, ConsumerContracts: contracts,
	})
	if err != nil {
		t.Fatal(err)
	}
	journal, err := NewVelocityJournal(config)
	if err != nil {
		t.Fatal(err)
	}
	// The healthy epoch exists before the cascade; checkpoints observe it later.
	f := prepareEmptyVelocityActivation(t, ctx, journal, tenant, [16]byte{221}, 20*time.Second)
	healthy, err := f.activate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Advance(ctx, kernel.GlobalAuthorityAdvanceRequest{CommandID: command, ExpectedGlobalVersion: 1, ActorVersion: 1, Reason: reason,
		Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
			Tenant: authorization.TenantID(control), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "global-operator"},
			Action: identity.GlobalAuthorityAdvanceOperation, Resource: authorization.Resource{Type: "identity.deployment-authority", ID: "deployment-a"},
		}}})
	if err != nil || result.GlobalAuthorityAdvance == nil {
		t.Fatal("global authority advance did not commit", err)
	}
	reconciler, err := NewGlobalCompromiseReconciler(GlobalCompromiseReconcilerConfig{Journal: journal, Contract: contracts["identity/risk"], Tenants: []string{tenant}, Freshness: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return globalCascadeFixture{ctx: ctx, config: config, journal: journal, contract: contracts["identity/risk"], reconciler: reconciler,
		scope:  kernel.RiskGlobalConsumerScope{AuthorityID: "deployment-a", CascadeID: result.GlobalAuthorityAdvance.CascadeID, SourceCommandID: command},
		tenant: tenant, healthy: healthy, activation: f}
}

func (f globalCascadeFixture) primaryNow(t *testing.T) time.Time {
	t.Helper()
	var now time.Time
	if err := f.config.Pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now.UTC()
}

func (f globalCascadeFixture) observation(at time.Time) GlobalCompromiseObservation {
	return GlobalCompromiseObservation{CascadeID: f.scope.CascadeID, Tenant: f.tenant, Epoch: f.activation.l.state.epoch, ObservedAt: at.UTC()}
}

func (f globalCascadeFixture) consumerState(t *testing.T) string {
	t.Helper()
	var state string
	if err := f.config.Pool.Raw().QueryRow(f.ctx, `SELECT state FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/risk'`, string(f.scope.CascadeID)).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestGlobalCompromiseReconcilerAcknowledgesOnlyWithFreshProof(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityCompromise)
	pending := func(name string) {
		t.Helper()
		if _, err := f.reconciler.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); !errors.Is(err, ErrGlobalCompromisePending) || f.consumerState(t) != "pending" {
			t.Fatal("acknowledgement reachable without its proof", name, err)
		}
	}
	pending("no checkpoint")

	var requested time.Time
	if err := f.config.Pool.Raw().QueryRow(f.ctx, `SELECT requested_at FROM identity.global_authority_cascades WHERE cascade_id=$1`, string(f.scope.CascadeID)).Scan(&requested); err != nil {
		t.Fatal(err)
	}
	// A read whose pre-read time precedes the request is not fresh, even if
	// it completed (and was recorded) after the request.
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.tenant, f.observation(requested.Add(-time.Millisecond))); err != nil {
		t.Fatal(err)
	}
	pending("pre-request observation")

	// Foreign tenants, future times and non-UTC times are refused outright.
	other := f.observation(f.primaryNow(t))
	other.Tenant = "other-tenant"
	var invalid identity.InvalidInputError
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.tenant, other); !errors.As(err, &invalid) {
		t.Fatal("checkpoint for a different tenant accepted", err)
	}
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.tenant, f.observation(f.primaryNow(t).Add(time.Hour))); !errors.Is(err, ErrGlobalCompromisePending) {
		t.Fatal("future-dated checkpoint accepted", err)
	}

	// A fresh post-request checkpoint plus a vetted schema acknowledges once.
	fresh := f.primaryNow(t)
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.tenant, f.observation(fresh)); err != nil {
		t.Fatal(err)
	}
	// An older observation never replaces the newer one.
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.tenant, f.observation(requested.Add(-time.Second))); err != nil {
		t.Fatal(err)
	}
	// An unvetted schema blocks the acknowledgement.
	if _, err := f.config.Pool.Raw().Exec(f.ctx, `ALTER TABLE risk_store.velocity_epochs ADD COLUMN unvetted text`); err != nil {
		t.Fatal(err)
	}
	pending("unvetted schema")
	if _, err := f.config.Pool.Raw().Exec(f.ctx, `ALTER TABLE risk_store.velocity_epochs DROP COLUMN unvetted`); err != nil {
		t.Fatal(err)
	}
	acked, err := f.reconciler.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope)
	if err != nil || acked.AcknowledgedAt.IsZero() || f.consumerState(t) != "applied" {
		t.Fatal("fresh vetted proof did not acknowledge", err)
	}
	replay, err := f.reconciler.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope)
	if err != nil || !replay.AcknowledgedAt.Equal(acked.AcknowledgedAt) {
		t.Fatal("acknowledgement replay changed the original", err)
	}
	// The logout acknowledgement cannot close a compromise cascade.
	var forbidden identity.ForbiddenError
	if _, err := f.reconciler.Reconcile(f.ctx, GlobalLogoutCascade, f.scope); !errors.As(err, &forbidden) {
		t.Fatal("logout reconcile accepted a compromise cascade", err)
	}
}

func TestGlobalCompromiseReconcilerRetiresLostOrStaleCheckpoints(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityCompromise)
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.tenant, f.observation(f.primaryNow(t))); err != nil {
		t.Fatal(err)
	}
	// Continuity loss after the checkpoint: the epoch is no longer healthy,
	// so its observation no longer counts.
	if err := f.activation.r.InvalidateHealthy(f.ctx, f.healthy); err != nil {
		t.Fatal(err)
	}
	if _, err := f.reconciler.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); !errors.Is(err, ErrGlobalCompromisePending) || f.consumerState(t) != "pending" {
		t.Fatal("checkpoint of a no-longer-healthy epoch acknowledged", err)
	}
	// A checkpoint for an epoch that is not healthy cannot be recorded.
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.tenant, f.observation(f.primaryNow(t))); !errors.Is(err, ErrGlobalCompromisePending) {
		t.Fatal("checkpoint of an unhealthy epoch recorded", err)
	}
}

func TestGlobalCompromiseReconcilerStaleWindow(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityCompromise)
	short, err := NewGlobalCompromiseReconciler(GlobalCompromiseReconcilerConfig{Journal: f.journal, Contract: f.contract, Tenants: []string{f.tenant}, Freshness: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := short.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.tenant, f.observation(f.primaryNow(t))); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(1100 * time.Millisecond)
	select {
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	case <-timer.C:
	}
	if _, err := short.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); !errors.Is(err, ErrGlobalCompromisePending) || f.consumerState(t) != "pending" {
		t.Fatal("stale checkpoint acknowledged", err)
	}
	if err := short.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.tenant, f.observation(f.primaryNow(t))); err != nil {
		t.Fatal(err)
	}
	if _, err := short.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); err != nil {
		t.Fatal("fresh checkpoint after a stale one did not acknowledge", err)
	}
}

func TestGlobalLogoutReconcilerAcknowledgesByTheSameProof(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityLogout)
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalLogoutCascade, f.scope, f.tenant, f.observation(f.primaryNow(t))); err != nil {
		t.Fatal(err)
	}
	var forbidden identity.ForbiddenError
	if _, err := f.reconciler.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); !errors.As(err, &forbidden) {
		t.Fatal("compromise reconcile accepted a logout cascade", err)
	}
	acked, err := f.reconciler.Reconcile(f.ctx, GlobalLogoutCascade, f.scope)
	if err != nil || acked.AcknowledgedAt.IsZero() || f.consumerState(t) != "applied" {
		t.Fatal("logout acknowledgement failed", err)
	}
}
