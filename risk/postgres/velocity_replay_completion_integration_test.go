//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var _ RiskReplayCompletedLifecycleWriter = (*identityoutbox.Contributor)(nil)

// replayCompletionWriter stands in for the canonical outbox owner: it writes
// the projection into a table inside the borrowed closure transaction, so a
// rollback removes it together with the native completion row.
type replayCompletionWriter struct {
	fail, duplicate bool
	calls           int
}

func (*replayCompletionWriter) RiskReplayCompletedSchema() identity.LifecycleEventSchemaV1 {
	return identity.LifecycleRiskReplayCompletedV1
}

func (w *replayCompletionWriter) PersistRiskReplayCompleted(ctx context.Context, tx pgx.Tx, p kernel.RiskReplayCompletedLifecycle) (bool, error) {
	w.calls++
	if w.fail {
		return false, errors.New("outbox unavailable")
	}
	if w.duplicate {
		return false, nil
	}
	r, err := p.StagedLifecycle()
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO risk_store.test_replay_events(event_id,tenant_id,subject_id,version,before_version) VALUES($1,$2,$3,$4,$5)`,
		string(r.CanonicalEnvelope.Record().EventID), string(r.TenantID), r.SubjectID, int64(r.AfterVersion), int64(r.BeforeVersion))
	return err == nil, err
}

func installReplayCompletion(t *testing.T, ctx context.Context, c VelocityJournalConfig) {
	t.Helper()
	installPublicationLifecycle(t, ctx, c)
	base := VelocityActivationMigrationSource{Base: VelocityPublicationMigrationSource{Base: VelocityCoverageMigrationSource{Base: VelocityAppliedMigrationSource{Base: VelocityReplayMigrationSource{Base: VelocityIntegrityMigrationSource{Base: VelocityIntentMigrationSource{Base: VelocityMigrationSource{Base: CounterMigrationSource{Base: ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: "risk_store", Version: 20}, Version: 21}, Version: 22}, Version: 23}, Version: 24}, Version: 25}, Version: 26}, Version: 27}, Version: 28}, Version: 29}, Version: 30}, Version: 31}
	publication := VelocityPublicationLifecycleMigrationSource{Base: base, Version: 32}
	old, err := publication.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h, err := (VelocityReplayCompletionMigrationSource{Base: publication, Version: 35}).Load(ctx)
	if err != nil || len(h) != len(old)+2 {
		t.Fatal("replay completion history", err)
	}
	for _, m := range h[len(old):] {
		if _, err := c.Pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
			t.Fatal("native replay completion expansion", m.Name(), err)
		}
	}
	if _, err := c.Pool.Raw().Exec(ctx, `CREATE TABLE risk_store.test_replay_events(event_id text PRIMARY KEY,tenant_id text NOT NULL,subject_id text NOT NULL,version bigint NOT NULL,before_version bigint NOT NULL)`); err != nil {
		t.Fatal(err)
	}
}

func TestVelocityReplayCompletionOncePerGenerationInClosureTransaction(t *testing.T) {
	ctx, config, _, _ := velocityUnavailableAuditFixture(t)
	installReplayCompletion(t, ctx, config)
	journal, err := NewVelocityJournal(config)
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	epoch := [16]byte{201}
	input := VelocityReplayCompletionInput{CommandID: tenant, CorrelationID: tenant, WorkerActorID: identity.SubjectID(tenant)}
	count := func(query string) int {
		t.Helper()
		var n int
		if err := config.Pool.Raw().QueryRow(ctx, query, string(tenant)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	completions := func() int {
		return count(`SELECT count(*) FROM risk_store.velocity_replay_completions WHERE tenant_id=$1`)
	}
	events := func() int { return count(`SELECT count(*) FROM risk_store.test_replay_events WHERE tenant_id=$1`) }

	j, _, _, v := risk.NewVelocityRecoveryAuthorities()
	r, err := NewVelocityRecovery(VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: 2 * time.Second, JournalIssuer: j, NativeVerifier: v})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := r.Acquire(ctx, string(tenant), epoch)
	if err != nil {
		t.Fatal(err)
	}
	// Controlled fixture provenance only; production cannot backdate coverage.
	if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '1 hour 1 second' WHERE tenant_id=$1 AND epoch=$2`, string(tenant), epoch[:]); err != nil {
		t.Fatal(err)
	}

	// An outbox failure rolls the native completion back with the closure.
	failing := &replayCompletionWriter{fail: true}
	c, err := r.PrepareReplayCompletion(ctx, lease, input, failing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareCoveredClosureCompleted(ctx, c); err == nil || failing.calls != 1 || completions() != 0 || events() != 0 {
		t.Fatal("outbox failure left a completion or event behind", err, failing.calls)
	}

	writer := &replayCompletionWriter{}
	c, err = r.PrepareReplayCompletion(ctx, lease, input, writer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareCoveredClosureCompleted(ctx, c); err != nil || writer.calls != 1 || completions() != 1 || events() != 1 {
		t.Fatal("first closure of the generation did not complete once", err, writer.calls)
	}
	var generation, version, before int64
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT c.generation::bigint,e.version,e.before_version FROM risk_store.velocity_replay_completions c JOIN risk_store.test_replay_events e ON e.tenant_id=c.tenant_id WHERE c.tenant_id=$1`, string(tenant)).Scan(&generation, &version, &before); err != nil {
		t.Fatal(err)
	}
	if generation != int64(lease.state.generation) || version != generation || before != 0 {
		t.Fatal("completion event version is not the lease generation", generation, version, before)
	}
	// The same closure retried, and a closure after renewal of the same
	// generation, record nothing new.
	if _, err := r.PrepareCoveredClosureCompleted(ctx, c); err != nil || writer.calls != 1 || completions() != 1 || events() != 1 {
		t.Fatal("retried closure completed the generation twice", err, writer.calls)
	}
	renewed, err := r.Renew(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareCoveredClosureCompleted(ctx, c); err == nil {
		t.Fatal("completion bound to a superseded lease closed")
	}
	c, err = r.PrepareReplayCompletion(ctx, renewed, input, writer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareCoveredClosureCompleted(ctx, c); err != nil || writer.calls != 1 || completions() != 1 || events() != 1 {
		t.Fatal("renewal of the same generation completed it again", err, writer.calls)
	}

	// A takeover after expiry is a new generation and completes once more.
	wait := time.NewTimer(2100 * time.Millisecond)
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-wait.C:
	}
	j2, _, _, v2 := risk.NewVelocityRecoveryAuthorities()
	successor, err := NewVelocityRecovery(VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: 5 * time.Second, JournalIssuer: j2, NativeVerifier: v2})
	if err != nil {
		t.Fatal(err)
	}
	taken, err := successor.Acquire(ctx, string(tenant), epoch)
	if err != nil || taken.state.generation <= renewed.state.generation {
		t.Fatal("takeover did not advance the generation", err)
	}
	c, err = successor.PrepareReplayCompletion(ctx, taken, input, writer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := successor.PrepareCoveredClosureCompleted(ctx, c); err != nil || writer.calls != 2 || completions() != 2 || events() != 2 {
		t.Fatal("new generation did not complete once", err, writer.calls)
	}
}

func TestVelocityReplayCompletionUniquenessConstraints(t *testing.T) {
	ctx, config, _, _ := velocityUnavailableAuditFixture(t)
	installReplayCompletion(t, ctx, config)
	db := config.Pool.Raw()
	ns := func(b byte) []byte {
		v := make([]byte, 32)
		v[0] = b
		return v
	}
	epoch := make([]byte, 16)
	epoch[0] = 9
	other := make([]byte, 16)
	other[0] = 10
	insertEpoch := func(namespace, epoch []byte) error {
		_, err := db.Exec(ctx, `INSERT INTO risk_store.velocity_epochs(tenant_id,namespace_digest,epoch,generation,maximum_window_us) VALUES('tenant',$1,$2,1,3600000000)`, namespace, epoch)
		return err
	}
	violates := func(err error, constraint string) bool {
		var pg *pgconn.PgError
		return errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == constraint
	}
	if err := insertEpoch(ns(1), epoch); err != nil {
		t.Fatal(err)
	}
	// One boot epoch per tenant lineage: a second namespace cannot reuse it.
	if err := insertEpoch(ns(2), epoch); !violates(err, "velocity_epoch_tenant_lineage") {
		t.Fatal("two namespaces of one tenant shared a boot epoch", err)
	}
	if err := insertEpoch(ns(2), other); err != nil {
		t.Fatal("distinct boot epoch in another namespace refused", err)
	}

	insertCompletion := func(namespace, epoch []byte, generation, event byte) error {
		id := make([]byte, 16)
		id[0] = event
		_, err := db.Exec(ctx, `INSERT INTO risk_store.velocity_replay_completions(tenant_id,namespace_digest,epoch,generation,event_id,command_id,completed_at) VALUES('tenant',$1,$2,$3,$4,'AAAAAAAAAAAAAAAAAAAAAA',clock_timestamp())`, namespace, epoch, int64(generation), id)
		return err
	}
	if err := insertCompletion(ns(1), epoch, 1, 1); err != nil {
		t.Fatal(err)
	}
	// At most one completion per (tenant, boot epoch, generation).
	if err := insertCompletion(ns(1), epoch, 1, 2); !violates(err, "velocity_replay_completions_pkey") {
		t.Fatal("generation completed twice", err)
	}
	if err := insertCompletion(ns(1), epoch, 2, 3); err != nil {
		t.Fatal("next generation refused", err)
	}
	if err := insertCompletion(ns(2), other, 1, 3); !violates(err, "velocity_replay_completions_event_id_key") {
		t.Fatal("event identity reused", err)
	}
}

func TestVelocityReplayCompletionUsesActualCanonicalOutbox(t *testing.T) {
	ctx, config, _, _ := velocityUnavailableAuditFixture(t)
	installReplayCompletion(t, ctx, config)
	journal, err := NewVelocityJournal(config)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	j, _, _, v := risk.NewVelocityRecoveryAuthorities()
	r, err := NewVelocityRecovery(VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: 20 * time.Second, JournalIssuer: j, NativeVerifier: v})
	if err != nil {
		t.Fatal(err)
	}
	epoch := [16]byte{202}
	lease, err := r.Acquire(ctx, string(tenant), epoch)
	if err != nil {
		t.Fatal(err)
	}
	// Controlled fixture provenance only; production cannot backdate coverage.
	if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '1 hour 1 second' WHERE tenant_id=$1 AND epoch=$2`, string(tenant), epoch[:]); err != nil {
		t.Fatal(err)
	}
	c, err := r.PrepareReplayCompletion(ctx, lease, VelocityReplayCompletionInput{CommandID: tenant, CorrelationID: tenant, WorkerActorID: identity.SubjectID(tenant)}, writer)
	if err != nil {
		t.Fatal(err)
	}
	messages := func() int {
		t.Helper()
		var n int
		if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1 AND topic='risk_valkey.replay_completed.v1'`, string(tenant)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for range 2 {
		if _, err := r.PrepareCoveredClosureCompleted(ctx, c); err != nil || messages() != 1 {
			t.Fatal("actual outbox did not retain exactly one completion", err)
		}
	}
	var raw []byte
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1`, string(tenant)).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	parsed, err := identity.ParseLifecycleEnvelopeV1(raw)
	s := parsed.Record()
	if err != nil || s.Schema != identity.LifecycleRiskReplayCompletedV1 || s.EventID != c.EventID() || s.AggregateVersion != lease.state.generation || s.TenantID != identity.TenantID(tenant) {
		t.Fatal("actual outbox payload is not the original replay completion", err)
	}
}

func TestVelocityReplayCompletionFailsClosed(t *testing.T) {
	ctx, config, dsn, databaseName := velocityUnavailableAuditFixture(t)
	installReplayCompletion(t, ctx, config)
	count := func(query, tenant string) int {
		t.Helper()
		var n int
		if err := config.Pool.Raw().QueryRow(ctx, query, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	prepare := func(selected VelocityJournalConfig, epoch [16]byte, writer RiskReplayCompletedLifecycleWriter) (VelocityRecovery, VelocityReplayCompletion, identity.CommandID) {
		t.Helper()
		journal, err := NewVelocityJournal(selected)
		if err != nil {
			t.Fatal(err)
		}
		tenant, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		j, _, _, v := risk.NewVelocityRecoveryAuthorities()
		r, err := NewVelocityRecovery(VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: 20 * time.Second, JournalIssuer: j, NativeVerifier: v})
		if err != nil {
			t.Fatal(err)
		}
		lease, err := r.Acquire(ctx, string(tenant), epoch)
		if err != nil {
			t.Fatal(err)
		}
		// Controlled fixture provenance only; production cannot backdate coverage.
		if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '1 hour 1 second' WHERE tenant_id=$1 AND epoch=$2`, string(tenant), epoch[:]); err != nil {
			t.Fatal(err)
		}
		c, err := r.PrepareReplayCompletion(ctx, lease, VelocityReplayCompletionInput{CommandID: tenant, CorrelationID: tenant, WorkerActorID: identity.SubjectID(tenant)}, writer)
		if err != nil {
			t.Fatal(err)
		}
		return r, c, tenant
	}
	completions := `SELECT count(*) FROM risk_store.velocity_replay_completions WHERE tenant_id=$1`
	events := `SELECT count(*) FROM risk_store.test_replay_events WHERE tenant_id=$1`

	// A writer that reports a retained duplicate for a brand-new completion
	// row cannot be trusted: the closure fails and the row rolls back.
	duplicate := &replayCompletionWriter{duplicate: true}
	r, c, tenant := prepare(config, [16]byte{211}, duplicate)
	if _, err := r.PrepareCoveredClosureCompleted(ctx, c); err == nil || duplicate.calls != 1 || count(completions, string(tenant)) != 0 {
		t.Fatal("new completion accepted a duplicate report from the outbox", err)
	}

	// A lost commit acknowledgement is ambiguous and names the original
	// command. The commit happened: a retry finds the row and emits nothing.
	selected := config
	var fault *commitAckFault
	selected.Pool, fault = newCommitAckPool(t, ctx, dsn, databaseName, nil)
	writer := &replayCompletionWriter{}
	epoch := [16]byte{212}
	r, c, tenant = prepare(selected, epoch, writer)
	fault.velocityClosure.Store(&epoch)
	var unknown identity.UnknownCommitError
	if _, err := r.PrepareCoveredClosureCompleted(ctx, c); !errors.As(err, &unknown) || unknown.CommandID != tenant || fault.hits.Load() != 1 {
		t.Fatal("lost closure commit was not reported as unknown for the original command", err, fault.hits.Load())
	}
	fault.velocityClosure.Store(nil)
	if count(completions, string(tenant)) != 1 || count(events, string(tenant)) != 1 {
		t.Fatal("committed completion and event were not retained together")
	}
	if _, err := r.PrepareCoveredClosureCompleted(ctx, c); err != nil || writer.calls != 1 || count(events, string(tenant)) != 1 {
		t.Fatal("reconciling the unknown commit completed the generation twice", err, writer.calls)
	}
}
