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
	"github.com/faustbrian/go-identity/risk"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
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
	native     risk.VelocityNativeVerifier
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
	// The Reference's social OAuth counters retain key versions; the vetted
	// schema, and the acknowledgement, must hold with that suffix installed.
	keyVersions, err := (CounterKeyVersionMigrationSource{Schema: "risk_store", Version: 2}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkpoints = append(checkpoints, keyVersions...)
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
	native, err := f.native.Verifier()
	if err != nil {
		t.Fatal(err)
	}
	reconciler, err := NewGlobalCompromiseReconciler(GlobalCompromiseReconcilerConfig{Journal: journal, NativeVerifier: native, Contract: contracts["identity/risk"], Tenants: []string{tenant}, RiskSchemas: []string{"risk_store"}, Freshness: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return globalCascadeFixture{ctx: ctx, config: config, journal: journal, native: native, contract: contracts["identity/risk"], reconciler: reconciler,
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

// observe seals an observation of a's current chain for the cascade through
// a's simulated native owner, dated by the primary's eligibility check.
func observe(t *testing.T, ctx context.Context, a velocityActivationCase, healthy VelocityHealthy, cascade identity.CascadeID) risk.VelocityGlobalObservation {
	t.Helper()
	eligibility, err := a.r.OwnedEligibility(ctx, healthy, a.owned, a.closed, a.published, a.confirmed, a.ack)
	if err != nil {
		t.Fatal(err)
	}
	opened, _, err := a.native.ObserveGlobal(ctx, cascade, a.owned, a.closed, a.published, a.confirmed, a.ack, eligibility)
	if err != nil {
		t.Fatal(err)
	}
	// The simulated native read succeeds; release is the post-read bracket.
	o, err := a.native.ReleaseGlobal(ctx, opened)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func (f globalCascadeFixture) observation(t *testing.T) risk.VelocityGlobalObservation {
	t.Helper()
	return observe(t, f.ctx, f.activation, f.healthy, f.scope.CascadeID)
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
	pendingFor := func(name string, want GlobalCompromisePendingError) {
		t.Helper()
		var reason GlobalCompromisePendingError
		if _, err := f.reconciler.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); !errors.As(err, &reason) || reason != want || f.consumerState(t) != "pending" {
			t.Fatal("acknowledgement reachable without its proof", name, err)
		}
	}
	pending := func(name string) {
		t.Helper()
		pendingFor(name, GlobalCompromisePendingError{Reason: PendingCheckpoint})
	}
	pending("no checkpoint")

	// A read whose pre-read time precedes the request is not fresh, even if
	// it completed (and was recorded) after the request.
	early := f.observation(t)
	if _, err := f.config.Pool.Raw().Exec(f.ctx, `UPDATE identity.global_authority_cascades SET requested_at=clock_timestamp() WHERE cascade_id=$1`, string(f.scope.CascadeID)); err != nil {
		t.Fatal(err)
	}
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, early); err != nil {
		t.Fatal(err)
	}
	pending("pre-request observation")

	// Foreign-sealed, zero and other-cascade observations are refused outright;
	// a plain struct cannot be presented at all.
	var invalid identity.InvalidInputError
	foreignGraph := prepareEmptyVelocityActivation(t, f.ctx, f.journal, f.tenant+"x", [16]byte{223}, 20*time.Second)
	foreignHealthy, err := foreignGraph.activate(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	forged := observe(t, f.ctx, foreignGraph, foreignHealthy, f.scope.CascadeID)
	both, err := NewGlobalCompromiseReconciler(GlobalCompromiseReconcilerConfig{Journal: f.journal, NativeVerifier: f.native, Contract: f.contract, Tenants: []string{f.tenant, f.tenant + "x"}, RiskSchemas: []string{"risk_store"}, Freshness: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := both.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, forged); !errors.As(err, &invalid) {
		t.Fatal("observation sealed by another native owner accepted", err)
	}
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, risk.VelocityGlobalObservation{}); !errors.As(err, &invalid) {
		t.Fatal("zero observation accepted", err)
	}
	// The same native owner observing the same configured tenant through a
	// journal of another namespace does not count for this journal.
	otherConfig := f.config
	otherConfig.Namespace = f.config.Namespace + "-other"
	otherJournal, err := NewVelocityJournal(otherConfig)
	if err != nil {
		t.Fatal(err)
	}
	otherRecovery, err := NewVelocityRecovery(VelocityRecoveryConfig{Journal: otherJournal, MaximumWindow: time.Hour, LeaseDuration: 20 * time.Second,
		JournalIssuer: f.activation.r.state.journalIssuer, NativeVerifier: f.activation.r.state.nativeVerifier})
	if err != nil {
		t.Fatal(err)
	}
	otherNamespace := prepareEmptyVelocityActivationWithOwner(t, f.ctx, otherRecovery, f.activation.native, f.tenant, [16]byte{224})
	otherHealthy, err := otherNamespace.activate(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, observe(t, f.ctx, otherNamespace, otherHealthy, f.scope.CascadeID)); !errors.As(err, &invalid) {
		t.Fatal("observation of another namespace accepted", err)
	}
	foreignCascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, observe(t, f.ctx, f.activation, f.healthy, foreignCascade)); !errors.As(err, &invalid) {
		t.Fatal("checkpoint of another cascade accepted", err)
	}
	// A durable, fresh, healthy checkpoint of another cascade does not count
	// for this one.
	if _, err := f.config.Pool.Raw().Exec(f.ctx, `INSERT INTO risk_store.global_compromise_checkpoints(cascade_id,tenant_id,namespace_digest,epoch,observed_at)
 SELECT $1,tenant_id,namespace_digest,epoch,clock_timestamp() FROM risk_store.velocity_epochs WHERE tenant_id=$2 AND namespace_digest=$3 AND state='healthy'`, string(foreignCascade), f.tenant, f.journal.state.namespace); err != nil {
		t.Fatal(err)
	}
	pending("checkpoint of another cascade")

	// A fresh post-request checkpoint plus a vetted schema acknowledges once.
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.observation(t)); err != nil {
		t.Fatal(err)
	}
	// An older observation never replaces the newer one.
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, early); err != nil {
		t.Fatal(err)
	}
	// An unvetted schema blocks the acknowledgement.
	if _, err := f.config.Pool.Raw().Exec(f.ctx, `ALTER TABLE risk_store.velocity_epochs ADD COLUMN unvetted text`); err != nil {
		t.Fatal(err)
	}
	pendingFor("unvetted schema", GlobalCompromisePendingError{Reason: PendingSchemaViolation, Schema: "risk_store"})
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
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.observation(t)); err != nil {
		t.Fatal(err)
	}
	// An observation sealed while healthy but presented after continuity loss.
	late := f.observation(t)
	// Continuity loss after the checkpoint: the epoch is no longer healthy,
	// so its observation no longer counts.
	if err := f.activation.r.InvalidateHealthy(f.ctx, f.healthy); err != nil {
		t.Fatal(err)
	}
	if _, err := f.reconciler.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); !errors.Is(err, ErrGlobalCompromisePending) || f.consumerState(t) != "pending" {
		t.Fatal("checkpoint of a no-longer-healthy epoch acknowledged", err)
	}
	// A checkpoint for an epoch that is not healthy cannot be recorded.
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, late); !errors.Is(err, ErrGlobalCompromisePending) {
		t.Fatal("checkpoint of an unhealthy epoch recorded", err)
	}
}

func TestGlobalCompromiseReconcilerStaleWindow(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityCompromise)
	short, err := NewGlobalCompromiseReconciler(GlobalCompromiseReconcilerConfig{Journal: f.journal, NativeVerifier: f.native, Contract: f.contract, Tenants: []string{f.tenant}, RiskSchemas: []string{"risk_store"}, Freshness: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := short.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.observation(t)); err != nil {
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
	if err := short.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.observation(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := short.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); err != nil {
		t.Fatal("fresh checkpoint after a stale one did not acknowledge", err)
	}
}

func TestGlobalLogoutReconcilerAcknowledgesByTheSameProof(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityLogout)
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalLogoutCascade, f.scope, f.observation(t)); err != nil {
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

func TestGlobalCompromiseReconcilerRequiresEveryConfiguredTenant(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityCompromise)
	secondID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	second := string(secondID)
	// The second tenant shares the first's native owner, as one risk/valkey
	// owner serves every configured tenant.
	other := prepareEmptyVelocityActivationWithOwner(t, f.ctx, f.activation.r, f.activation.native, second, [16]byte{222})
	otherHealthy, err := other.activate(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var invalid identity.InvalidInputError
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, observe(t, f.ctx, other, otherHealthy, f.scope.CascadeID)); !errors.As(err, &invalid) {
		t.Fatal("checkpoint of an unconfigured tenant accepted", err)
	}
	both, err := NewGlobalCompromiseReconciler(GlobalCompromiseReconcilerConfig{Journal: f.journal, NativeVerifier: f.native, Contract: f.contract, Tenants: []string{f.tenant, second}, RiskSchemas: []string{"risk_store"}, Freshness: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := both.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.observation(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := both.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); !errors.Is(err, ErrGlobalCompromisePending) || f.consumerState(t) != "pending" {
		t.Fatal("one of two configured tenants acknowledged", err)
	}
	if err := both.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, observe(t, f.ctx, other, otherHealthy, f.scope.CascadeID)); err != nil {
		t.Fatal(err)
	}
	if _, err := both.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); err != nil || f.consumerState(t) != "applied" {
		t.Fatal("every configured tenant checkpointed but not acknowledged", err)
	}
}

func TestGlobalCompromiseReconcilerVetsEveryRiskSchema(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityCompromise)
	if _, err := f.config.Pool.Raw().Exec(f.ctx, `CREATE SCHEMA hibp_extra; CREATE TABLE hibp_extra.unvetted(id integer)`); err != nil {
		t.Fatal(err)
	}
	both, err := NewGlobalCompromiseReconciler(GlobalCompromiseReconcilerConfig{Journal: f.journal, NativeVerifier: f.native, Contract: f.contract, Tenants: []string{f.tenant}, RiskSchemas: []string{"hibp_extra", "risk_store"}, Freshness: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := both.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.observation(t)); err != nil {
		t.Fatal(err)
	}
	var reason GlobalCompromisePendingError
	if _, err := both.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); !errors.As(err, &reason) || reason != (GlobalCompromisePendingError{Reason: PendingSchemaViolation, Schema: "hibp_extra"}) || !errors.Is(err, ErrGlobalCompromisePending) || f.consumerState(t) != "pending" {
		t.Fatal("unvetted table in a second risk schema acknowledged, or its reason was not named", err)
	}
	if _, err := f.config.Pool.Raw().Exec(f.ctx, `DROP TABLE hibp_extra.unvetted`); err != nil {
		t.Fatal(err)
	}
	// An installed risk schema missing from RiskSchemas keeps it pending too.
	if _, err := f.config.Pool.Raw().Exec(f.ctx, `CREATE SCHEMA hibp_unlisted; CREATE TABLE hibp_unlisted.hibp_cache_profiles(id integer)`); err != nil {
		t.Fatal(err)
	}
	if _, err := both.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); !errors.As(err, &reason) || reason != (GlobalCompromisePendingError{Reason: PendingSchemaUnconfigured, Schema: "hibp_unlisted"}) || f.consumerState(t) != "pending" {
		t.Fatal("risk schema missing from RiskSchemas acknowledged, or its reason was not named", err)
	}
	if _, err := f.config.Pool.Raw().Exec(f.ctx, `DROP SCHEMA hibp_unlisted CASCADE`); err != nil {
		t.Fatal(err)
	}
	if _, err := both.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); err != nil || f.consumerState(t) != "applied" {
		t.Fatal("vetted risk schemas did not acknowledge", err)
	}
	if _, err := f.config.Pool.Raw().Exec(f.ctx, `DROP SCHEMA hibp_extra`); err != nil {
		t.Fatal(err)
	}
}

// A recovery holding a configured tenant's exclusive scope lock blocks both
// recording and acknowledging, so neither can commit against an epoch the
// recovery is retiring.
func TestGlobalCompromiseReconcilerHoldsTenantScopeLocks(t *testing.T) {
	f := newGlobalCascadeFixture(t, identity.GlobalAuthorityCompromise)
	hold := func() pgx.Tx {
		t.Helper()
		tx, err := f.config.Pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		// A failed assertion must not leave the lock's connection open past
		// the fixture's teardown.
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		if err := f.journal.state.scopeLock(f.ctx, tx, f.tenant, false); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	blocked := func() context.Context {
		ctx, cancel := context.WithTimeout(f.ctx, 300*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	// Observe first: the observation's own eligibility check takes the same
	// scope lock.
	observed := f.observation(t)
	recovery := hold()
	if err := f.reconciler.RecordCheckpoint(blocked(), GlobalCompromiseCascade, f.scope, observed); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("checkpoint recorded while recovery held the tenant scope, or its deadline was redacted", err)
	}
	if err := recovery.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.reconciler.RecordCheckpoint(f.ctx, GlobalCompromiseCascade, f.scope, f.observation(t)); err != nil {
		t.Fatal(err)
	}
	recovery = hold()
	if _, err := f.reconciler.Reconcile(blocked(), GlobalCompromiseCascade, f.scope); !errors.Is(err, context.DeadlineExceeded) || f.consumerState(t) != "pending" {
		t.Fatal("acknowledged while recovery held the tenant scope, or its deadline was redacted", err)
	}
	if err := recovery.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(f.ctx)
	cancel()
	if err := f.reconciler.RecordCheckpoint(cancelled, GlobalCompromiseCascade, f.scope, f.observation(t)); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled checkpoint lost its cancellation", err)
	}
	if _, err := f.reconciler.Reconcile(cancelled, GlobalCompromiseCascade, f.scope); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled acknowledgement lost its cancellation", err)
	}
	if _, err := f.reconciler.Reconcile(f.ctx, GlobalCompromiseCascade, f.scope); err != nil || f.consumerState(t) != "applied" {
		t.Fatal("acknowledgement failed after recovery released the scope", err)
	}
}
