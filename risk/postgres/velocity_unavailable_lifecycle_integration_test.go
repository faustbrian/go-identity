//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

var _ RiskEpochUnavailableLifecycleWriter = (*identityoutbox.Contributor)(nil)

// misreportingUnavailableWriter answers persistence with a fixed inserted
// flag and writes nothing, standing in for a broken outbox owner.
type misreportingUnavailableWriter struct{ inserted bool }

func (misreportingUnavailableWriter) RiskEpochUnavailableSchema() identity.LifecycleEventSchemaV1 {
	return identity.LifecycleRiskEpochUnavailableV1
}

func (w misreportingUnavailableWriter) PersistRiskEpochUnavailable(context.Context, pgx.Tx, kernel.RiskEpochUnavailableLifecycle) (bool, error) {
	return w.inserted, nil
}

func installUnavailableLifecycle(t *testing.T, ctx context.Context, c VelocityJournalConfig) {
	t.Helper()
	installPublicationLifecycle(t, ctx, c)
	base := VelocityActivationMigrationSource{Base: VelocityPublicationMigrationSource{Base: VelocityCoverageMigrationSource{Base: VelocityAppliedMigrationSource{Base: VelocityReplayMigrationSource{Base: VelocityIntegrityMigrationSource{Base: VelocityIntentMigrationSource{Base: VelocityMigrationSource{Base: CounterMigrationSource{Base: ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: "risk_store", Version: 20}, Version: 21}, Version: 22}, Version: 23}, Version: 24}, Version: 25}, Version: 26}, Version: 27}, Version: 28}, Version: 29}, Version: 30}, Version: 31}
	publication := VelocityPublicationLifecycleMigrationSource{Base: base, Version: 32}
	old, err := publication.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h, err := (VelocityUnavailableLifecycleMigrationSource{Base: publication, Version: 37}).Load(ctx)
	if err != nil || len(h) != len(old)+2 {
		t.Fatal("unavailable lifecycle history", err)
	}
	for _, m := range h[len(old):] {
		if _, err := c.Pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
			t.Fatal("native unavailable lifecycle expansion", m.Name(), err)
		}
	}
}

// healthyPublishedEpoch activates an epoch whose publication was recorded as a
// canonical lifecycle event, so its lifecycle revision is 1.
func healthyPublishedEpoch(t *testing.T, ctx context.Context, journal VelocityJournal, writer RiskEpochPublicationLifecycleWriter, epoch byte) (velocityActivationCase, VelocityHealthy, identity.CommandID) {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	f := prepareVelocityPublicationAudit(t, ctx, journal, string(command), [16]byte{epoch})
	audit, err := f.r.PreparePublicationAudit(ctx, f.l, f.owned, f.cut, f.closed, f.published, VelocityPublicationAuditInput{CommandID: command, CorrelationID: command, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := f.r.PreparePublicationLifecycle(ctx, audit, writer)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.r.ConfirmPublicationLifecycle(ctx, lifecycle); err != nil {
		t.Fatal(err)
	}
	f.confirmed, err = f.r.OwnedConfirmation(ctx, f.l, f.owned, f.cut, f.closed, f.published)
	if err != nil {
		t.Fatal(err)
	}
	f.ack, err = f.native.AcknowledgeNativeConfirmation(ctx, f.owned, f.closed, f.published, f.confirmed)
	if err != nil {
		t.Fatal(err)
	}
	healthy, err := f.activate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return f, healthy, command
}

func TestInvalidateHealthyLifecycleWithdrawsPublishedEpochOnce(t *testing.T) {
	ctx, config, dsn, databaseName := velocityUnavailableAuditFixture(t)
	installUnavailableLifecycle(t, ctx, config)
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	journal, err := NewVelocityJournal(config)
	if err != nil {
		t.Fatal(err)
	}
	unavailableMessages := func(tenant identity.CommandID) int {
		t.Helper()
		var n int
		if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1 AND topic='risk_valkey.epoch_unavailable.v1'`, string(tenant)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	epochState := func(f velocityActivationCase) (string, string, *string) {
		t.Helper()
		var state, revision string
		var withdrawn *string
		if err := config.Pool.Raw().QueryRow(ctx, `SELECT state,lifecycle_revision::text,unavailable_lifecycle_revision::text FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, f.l.state.tenant, journal.state.namespace, f.l.state.epoch[:]).Scan(&state, &revision, &withdrawn); err != nil {
			t.Fatal(err)
		}
		return state, revision, withdrawn
	}
	prepare := func(f velocityActivationCase, healthy VelocityHealthy) VelocityUnavailableLifecycle {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		audit, err := f.r.PrepareUnavailableAudit(ctx, healthy, VelocityUnavailableAuditInput{CommandID: command, CorrelationID: command, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)})
		if err != nil {
			t.Fatal(err)
		}
		lifecycle, err := f.r.PrepareUnavailableLifecycle(ctx, audit, writer)
		if err != nil {
			t.Fatal(err)
		}
		return lifecycle
	}

	t.Run("commit-replay-fresh", func(t *testing.T) {
		f, healthy, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 151)
		lifecycle := prepare(f, healthy)
		if err := f.r.InvalidateHealthyLifecycle(ctx, lifecycle); err != nil {
			t.Fatal("published epoch withdrawal failed", err)
		}
		state, revision, withdrawn := epochState(f)
		if state != "unavailable" || revision != "2" || withdrawn == nil || *withdrawn != "2" || unavailableMessages(tenant) != 1 {
			t.Fatal("withdrawal did not advance the publication head once", state, revision, unavailableMessages(tenant))
		}
		var raw []byte
		if err := config.Pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1 AND topic='risk_valkey.epoch_unavailable.v1'`, string(tenant)).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		event, err := identity.ParseLifecycleEnvelopeV1(raw)
		s := event.Record()
		if err != nil || s.EventID != lifecycle.EventID() || s.AggregateVersion != 2 || s.EpochUnavailable.BeforeVersion != 1 ||
			s.AggregateID != identity.SubjectID(base64.RawURLEncoding.EncodeToString(f.l.state.epoch[:])) || s.TenantID != identity.TenantID(tenant) {
			t.Fatal("withdrawal event is not the original epoch transition", err)
		}
		// The exact original value reconciles as a retained duplicate.
		if err := f.r.InvalidateHealthyLifecycle(ctx, lifecycle); err != nil || unavailableMessages(tenant) != 1 {
			t.Fatal("exact withdrawal replay changed the outcome", err)
		}
		// A freshly prepared withdrawal cannot invent a second transition.
		if err := f.r.InvalidateHealthyLifecycle(ctx, prepare(f, healthy)); err == nil || unavailableMessages(tenant) != 1 {
			t.Fatal("fresh withdrawal invented a second transition", err)
		}
	})

	t.Run("outbox-failure-rolls-back", func(t *testing.T) {
		f, healthy, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 152)
		lifecycle := prepare(f, healthy)
		auditCount := func() int {
			t.Helper()
			var n int
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1`, string(tenant)).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		auditsBefore := auditCount()
		if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_epoch_unavailable() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.topic='risk_valkey.epoch_unavailable.v1' THEN RAISE EXCEPTION 'synthetic outbox denial'; END IF; RETURN NEW; END$$;
CREATE TRIGGER reject_epoch_unavailable BEFORE INSERT ON public.outbox_messages FOR EACH ROW EXECUTE FUNCTION public.reject_epoch_unavailable()`); err != nil {
			t.Fatal(err)
		}
		err := f.r.InvalidateHealthyLifecycle(ctx, lifecycle)
		if _, dropErr := config.Pool.Raw().Exec(ctx, `DROP TRIGGER reject_epoch_unavailable ON public.outbox_messages; DROP FUNCTION public.reject_epoch_unavailable()`); dropErr != nil {
			t.Fatal(dropErr)
		}
		state, revision, withdrawn := epochState(f)
		if err == nil || state != "healthy" || revision != "1" || withdrawn != nil || unavailableMessages(tenant) != 0 || auditCount() != auditsBefore {
			t.Fatal("outbox failure left a withdrawal, audit or state change behind", err, state, revision)
		}
		if err := f.r.InvalidateHealthyLifecycle(ctx, lifecycle); err != nil || unavailableMessages(tenant) != 1 {
			t.Fatal("retry after the outbox recovered did not withdraw once", err)
		}
	})

	t.Run("writer-misreports-fails-closed", func(t *testing.T) {
		f, healthy, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 155)
		audits := func() int {
			t.Helper()
			var n int
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1`, string(tenant)).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := audits()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		audit, err := f.r.PrepareUnavailableAudit(ctx, healthy, VelocityUnavailableAuditInput{CommandID: command, CorrelationID: command, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)})
		if err != nil {
			t.Fatal(err)
		}
		// A first withdrawal reported as a retained duplicate is refused.
		broken, err := f.r.PrepareUnavailableLifecycle(ctx, audit, misreportingUnavailableWriter{inserted: false})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.r.InvalidateHealthyLifecycle(ctx, broken); err == nil {
			t.Fatal("first withdrawal accepted a duplicate report")
		}
		if state, revision, withdrawn := epochState(f); state != "healthy" || revision != "1" || withdrawn != nil || audits() != before {
			t.Fatal("refused withdrawal changed the epoch or audit", state, revision)
		}
		real, err := f.r.PrepareUnavailableLifecycle(ctx, audit, writer)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.r.InvalidateHealthyLifecycle(ctx, real); err != nil || unavailableMessages(tenant) != 1 {
			t.Fatal("real withdrawal after the refused one failed", err)
		}
		// A reconcile reported as new persistence is refused too.
		replay := VelocityUnavailableLifecycle{state: &velocityUnavailableLifecycle{owner: real.state.owner, audit: real.state.audit, writer: misreportingUnavailableWriter{inserted: true}, event: real.state.event}}
		committedAudits := audits()
		if err := f.r.InvalidateHealthyLifecycle(ctx, replay); err == nil {
			t.Fatal("reconcile accepted a new-persistence report")
		}
		if state, revision, withdrawn := epochState(f); state != "unavailable" || revision != "2" || withdrawn == nil || *withdrawn != "2" || audits() != committedAudits || unavailableMessages(tenant) != 1 {
			t.Fatal("refused reconcile changed the epoch, audit or outbox", state, revision)
		}
	})

	t.Run("reconcile-after-plain-invalidation-refused", func(t *testing.T) {
		f, healthy, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 156)
		lifecycle := prepare(f, healthy)
		if err := f.r.InvalidateHealthy(ctx, healthy); err != nil {
			t.Fatal(err)
		}
		if err := f.r.InvalidateHealthyLifecycle(ctx, lifecycle); err == nil || unavailableMessages(tenant) != 0 {
			t.Fatal("withdrawal reconciled against a plain invalidation", err)
		}
		if state, revision, withdrawn := epochState(f); state != "unavailable" || revision != "1" || withdrawn != nil {
			t.Fatal("refused reconcile changed the epoch", state, revision)
		}
	})

	t.Run("withdrawal-head-invalidates-without-event", func(t *testing.T) {
		f, healthy, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 158)
		lifecycle := prepare(f, healthy)
		// Mixed mode: a still-healthy epoch whose head is already a withdrawal
		// (for example republished without a lifecycle event after a takeover
		// withdrew it). Invalidation proceeds and emits nothing, as retirement does.
		if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET lifecycle_revision=2,unavailable_lifecycle_revision=2,unavailable_lifecycle_event_id=decode(repeat('ef',16),'hex') WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, f.l.state.tenant, journal.state.namespace, f.l.state.epoch[:]); err != nil {
			t.Fatal(err)
		}
		if err := f.r.InvalidateHealthyLifecycle(ctx, lifecycle); err != nil {
			t.Fatal("invalidation refused a withdrawal head", err)
		}
		if state, revision, _ := epochState(f); state != "unavailable" || revision != "2" || unavailableMessages(tenant) != 0 {
			t.Fatal("withdrawal head emitted or did not invalidate", state, revision)
		}
		// Reconciling that committed no-emit invalidation is a no-op success.
		if err := f.r.InvalidateHealthyLifecycle(ctx, lifecycle); err != nil || unavailableMessages(tenant) != 0 {
			t.Fatal("reconcile after a foreign withdrawal head was refused or emitted", err)
		}
		if state, revision, _ := epochState(f); state != "unavailable" || revision != "2" {
			t.Fatal("no-op reconcile changed the epoch", state, revision)
		}
	})

	t.Run("reused-command-conflicts", func(t *testing.T) {
		f, healthy, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 150)
		first := prepare(f, healthy)
		if err := f.r.InvalidateHealthyLifecycle(ctx, first); err != nil || unavailableMessages(tenant) != 1 {
			t.Fatal(err)
		}
		g, other, otherTenant := healthyPublishedEpoch(t, ctx, journal, writer, 149)
		command := first.state.audit.command
		audit, err := g.r.PrepareUnavailableAudit(ctx, other, VelocityUnavailableAuditInput{CommandID: command, CorrelationID: command, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)})
		if err != nil {
			t.Fatal(err)
		}
		reused, err := g.r.PrepareUnavailableLifecycle(ctx, audit, writer)
		if err != nil {
			t.Fatal(err)
		}
		var conflict identity.ConflictError
		if err := g.r.InvalidateHealthyLifecycle(ctx, reused); !errors.As(err, &conflict) || unavailableMessages(otherTenant) != 0 {
			t.Fatal("reused invalidation command was not refused as a conflict", err)
		}
		if state, revision, _ := epochState(g); state != "healthy" || revision != "1" {
			t.Fatal("refused invalidation changed the epoch", state, revision)
		}
	})

	t.Run("half-null-withdrawal-rejected", func(t *testing.T) {
		f, _, _ := healthyPublishedEpoch(t, ctx, journal, writer, 157)
		for name, set := range map[string]string{
			"revision-only": `lifecycle_revision=2,unavailable_lifecycle_revision=2`,
			"event-only":    `lifecycle_revision=2,unavailable_lifecycle_event_id=decode(repeat('cd',16),'hex')`,
		} {
			_, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET `+set+` WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, f.l.state.tenant, journal.state.namespace, f.l.state.epoch[:])
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "velocity_epoch_unavailable_lifecycle_valid" {
				t.Fatal("half-null withdrawal row accepted", name, err)
			}
		}
	})

	t.Run("unpublished-emits-nothing", func(t *testing.T) {
		tenant, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		f := prepareEmptyVelocityActivation(t, ctx, journal, string(tenant), [16]byte{153}, 20*time.Second)
		healthy, err := f.activate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.r.InvalidateHealthyLifecycle(ctx, prepare(f, healthy)); err != nil {
			t.Fatal("unpublished epoch invalidation failed", err)
		}
		state, revision, withdrawn := epochState(f)
		if state != "unavailable" || revision != "0" || withdrawn != nil || unavailableMessages(tenant) != 0 {
			t.Fatal("epoch without a publication event emitted a withdrawal", state, revision)
		}
	})

	t.Run("lost-commit-ack", func(t *testing.T) {
		selected := config
		var fault *commitAckFault
		selected.Pool, fault = newCommitAckPool(t, ctx, dsn, databaseName, nil)
		faultJournal, err := NewVelocityJournal(selected)
		if err != nil {
			t.Fatal(err)
		}
		f, healthy, tenant := healthyPublishedEpoch(t, ctx, faultJournal, writer, 154)
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		audit, err := f.r.PrepareUnavailableAudit(ctx, healthy, VelocityUnavailableAuditInput{CommandID: command, CorrelationID: command, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)})
		if err != nil {
			t.Fatal(err)
		}
		lifecycle, err := f.r.PrepareUnavailableLifecycle(ctx, audit, writer)
		if err != nil {
			t.Fatal(err)
		}
		fault.velocityInvalidate.Store(&f.l.state.epoch)
		var unknown identity.UnknownCommitError
		if err := f.r.InvalidateHealthyLifecycle(ctx, lifecycle); !errors.As(err, &unknown) || unknown.CommandID != command || fault.hits.Load() != 1 {
			t.Fatal("lost withdrawal commit was not unknown for the original command", err)
		}
		fault.velocityInvalidate.Store(nil)
		if unavailableMessages(tenant) != 1 {
			t.Fatal("committed withdrawal event not retained with the state change")
		}
		if err := f.r.InvalidateHealthyLifecycle(ctx, lifecycle); err != nil || unavailableMessages(tenant) != 1 {
			t.Fatal("reconciling the unknown withdrawal emitted again", err)
		}
	})
}
