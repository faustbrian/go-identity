//go:build integration

package postgres

import (
	"errors"
	"github.com/faustbrian/go-audit"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestAcquireRetiringLifecycleWithdrawsUnwithdrawnPublicationHead(t *testing.T) {
	ctx, config, _, _ := velocityUnavailableAuditFixture(t)
	installUnavailableLifecycle(t, ctx, config)
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	journal, err := NewVelocityJournal(config)
	if err != nil {
		t.Fatal(err)
	}
	db := config.Pool.Raw()
	messages := func(tenant string) int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1 AND topic='risk_valkey.epoch_unavailable.v1'`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Controlled fixture: end the live lease so a successor may acquire now
	// instead of waiting out the fixture's long lease. A healthy epoch's lease
	// must still end after its activation.
	expire := func(tenant string) {
		t.Helper()
		if _, err := db.Exec(ctx, `UPDATE risk_store.velocity_epochs SET lease_expires_at=COALESCE(activated_at+interval '1 microsecond',clock_timestamp()-interval '1 second') WHERE tenant_id=$1 AND state<>'retired' AND lease_expires_at IS NOT NULL`, tenant); err != nil {
			t.Fatal(err)
		}
	}
	epochRow := func(tenant string, epoch [16]byte) (string, string) {
		t.Helper()
		var state, revision string
		if err := db.QueryRow(ctx, `SELECT state,lifecycle_revision::text FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND epoch=$2`, tenant, epoch[:]).Scan(&state, &revision); err != nil {
			t.Fatal(err)
		}
		return state, revision
	}
	const worker identity.SubjectID = "AgICAgICAgICAgICAgICAg"
	const policyID = "AwMDAwMDAwMDAwMDAwMDAw"
	attribution := func() VelocityRetirementLifecycleInput {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		correlation, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return VelocityRetirementLifecycleInput{CommandID: command, CorrelationID: correlation, WorkerActorID: worker, PolicyID: policyID}
	}
	var last VelocityRetirementLifecycleInput
	retire := func(r VelocityRecovery, tenant string, next byte) error {
		t.Helper()
		last = attribution()
		expire(tenant)
		_, err := r.AcquireRetiringLifecycle(ctx, tenant, [16]byte{next}, last, writer)
		return err
	}
	retirementAudits := func(tenant string) int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action='identity.risk_valkey.retire_epoch'`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	confirmedReplaying := func(epoch byte) (velocityActivationCase, string) {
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
		return f, string(command)
	}

	t.Run("healthy-published", func(t *testing.T) {
		f, _, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 161)
		if err := retire(f.r, string(tenant), 171); err != nil {
			t.Fatal("retiring acquisition failed", err)
		}
		state, revision := epochRow(string(tenant), f.l.state.epoch)
		if state != "retired" || revision != "2" || messages(string(tenant)) != 1 {
			t.Fatal("healthy published epoch was not withdrawn once at retirement", state, revision)
		}
		var raw []byte
		if err := db.QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1 AND topic='risk_valkey.epoch_unavailable.v1'`, string(tenant)).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		event, err := identity.ParseLifecycleEnvelopeV1(raw)
		s := event.Record()
		if err != nil || s.AggregateVersion != 2 || s.EpochUnavailable.BeforeVersion != 1 || s.CommandID != last.CommandID || s.CorrelationID != last.CorrelationID || s.Actor.ID != worker {
			t.Fatal("retirement withdrawal is not the attributed next epoch transition", err)
		}
		// The cause joins through the command: one protected retire_epoch audit
		// with the same command, worker and correlation.
		var wire []byte
		if err := db.QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE tenant_id=$1 AND action='identity.risk_valkey.retire_epoch'`, string(tenant)).Scan(&wire); err != nil {
			t.Fatal("retirement audit missing", err)
		}
		record, err := audit.ParseCanonicalJSON(wire, audit.DefaultLimits())
		if err != nil || record.Context().CausationID() != string(last.CommandID) || record.Attributes()["command.id"] != string(last.CommandID) ||
			record.Context().CorrelationID() != string(last.CorrelationID) || record.Actor().ID() != string(worker) || record.Actor().Kind() != audit.ActorSystem ||
			record.Attributes()["retention.class"] != "protected" || record.Subject().ID() != string(s.AggregateID) {
			t.Fatal("retirement audit does not carry the withdrawal's attribution", err)
		}
		// The unpublished successor retires without an event or audit.
		if err := retire(f.r, string(tenant), 172); err != nil || messages(string(tenant)) != 1 || retirementAudits(string(tenant)) != 1 {
			t.Fatal("retiring an unpublished epoch emitted a withdrawal", err)
		}
	})

	t.Run("replaying-confirmed", func(t *testing.T) {
		f, tenant := confirmedReplaying(162)
		if err := retire(f.r, tenant, 173); err != nil || messages(tenant) != 1 {
			t.Fatal("confirmed replaying epoch was not withdrawn at retirement", err)
		}
	})

	t.Run("replaying-after-renewal", func(t *testing.T) {
		f, tenant := confirmedReplaying(163)
		if _, err := f.r.Renew(ctx, f.l); err != nil {
			t.Fatal(err)
		}
		if messages(tenant) != 0 {
			t.Fatal("renewal emitted a withdrawal")
		}
		// The cleared publication is still the head and must not stand forever.
		if err := retire(f.r, tenant, 174); err != nil || messages(tenant) != 1 {
			t.Fatal("retiring a renewal-cleared publication did not withdraw it once", err)
		}
		var raw []byte
		if err := db.QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1 AND topic='risk_valkey.epoch_unavailable.v1'`, tenant).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		event, err := identity.ParseLifecycleEnvelopeV1(raw)
		if err != nil || event.Record().AggregateVersion != 2 || event.Record().EpochUnavailable.BeforeVersion != 1 {
			t.Fatal("renewal-cleared withdrawal is not the next transition", err)
		}
	})

	t.Run("plainly-invalidated-then-retired", func(t *testing.T) {
		f, healthy, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 168)
		if err := f.r.InvalidateHealthy(ctx, healthy); err != nil {
			t.Fatal(err)
		}
		if err := retire(f.r, string(tenant), 179); err != nil || messages(string(tenant)) != 1 {
			t.Fatal("retiring a plainly invalidated published epoch did not withdraw it once", err)
		}
	})

	t.Run("same-epoch-takeover", func(t *testing.T) {
		f, tenant := confirmedReplaying(169)
		expire(tenant)
		if _, err := f.r.AcquireRetiringLifecycle(ctx, tenant, f.l.state.epoch, attribution(), writer); err != nil {
			t.Fatal(err)
		}
		state, revision := epochRow(tenant, f.l.state.epoch)
		if state != "replaying" || revision != "2" || messages(tenant) != 1 || retirementAudits(tenant) != 1 {
			t.Fatal("same-epoch takeover did not withdraw and audit the ended publication once", state, revision)
		}
		// The next generation is a new takeover of an already-withdrawn head.
		expire(tenant)
		if _, err := f.r.AcquireRetiringLifecycle(ctx, tenant, f.l.state.epoch, attribution(), writer); err != nil || messages(tenant) != 1 {
			t.Fatal("withdrawn head emitted again on takeover", err)
		}
	})

	t.Run("invalidated-then-retired", func(t *testing.T) {
		f, healthy, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 164)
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
		if err := f.r.InvalidateHealthyLifecycle(ctx, lifecycle); err != nil {
			t.Fatal(err)
		}
		if err := retire(f.r, string(tenant), 175); err != nil || messages(string(tenant)) != 1 || retirementAudits(string(tenant)) != 0 {
			t.Fatal("retirement withdrew or audited an already-withdrawn epoch again", err)
		}
	})

	t.Run("withdrawal-head-emits-nothing", func(t *testing.T) {
		f, _, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 165)
		// A withdrawal head on a still-healthy epoch is not a first
		// withdrawal: retirement proceeds and emits nothing.
		if _, err := db.Exec(ctx, `UPDATE risk_store.velocity_epochs SET lifecycle_revision=2,unavailable_lifecycle_revision=2,unavailable_lifecycle_event_id=decode(repeat('ab',16),'hex') WHERE tenant_id=$1 AND epoch=$2`, string(tenant), f.l.state.epoch[:]); err != nil {
			t.Fatal(err)
		}
		if err := retire(f.r, string(tenant), 176); err != nil {
			t.Fatal("retirement refused a withdrawal head", err)
		}
		if state, revision := epochRow(string(tenant), f.l.state.epoch); state != "retired" || revision != "2" || messages(string(tenant)) != 0 || retirementAudits(string(tenant)) != 0 {
			t.Fatal("withdrawal head emitted, audited or advanced", state, revision)
		}
	})

	t.Run("outbox-failure-aborts-acquisition", func(t *testing.T) {
		f, _, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 166)
		if _, err := db.Exec(ctx, `CREATE FUNCTION public.reject_retirement_unavailable() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.topic='risk_valkey.epoch_unavailable.v1' THEN RAISE EXCEPTION 'synthetic outbox denial'; END IF; RETURN NEW; END$$;
CREATE TRIGGER reject_retirement_unavailable BEFORE INSERT ON public.outbox_messages FOR EACH ROW EXECUTE FUNCTION public.reject_retirement_unavailable()`); err != nil {
			t.Fatal(err)
		}
		err := retire(f.r, string(tenant), 177)
		if _, dropErr := db.Exec(ctx, `DROP TRIGGER reject_retirement_unavailable ON public.outbox_messages; DROP FUNCTION public.reject_retirement_unavailable()`); dropErr != nil {
			t.Fatal(dropErr)
		}
		state, revision := epochRow(string(tenant), f.l.state.epoch)
		if err == nil || state != "healthy" || revision != "1" || messages(string(tenant)) != 0 {
			t.Fatal("outbox failure retired the epoch or left a withdrawal", err, state, revision)
		}
		if err := retire(f.r, string(tenant), 177); err != nil || messages(string(tenant)) != 1 {
			t.Fatal("retry after the outbox recovered did not withdraw once", err)
		}
	})

	t.Run("reused-command-conflicts", func(t *testing.T) {
		f, _, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 160)
		if err := retire(f.r, string(tenant), 180); err != nil || messages(string(tenant)) != 1 {
			t.Fatal(err)
		}
		reused := last
		g, _, other := healthyPublishedEpoch(t, ctx, journal, writer, 159)
		expire(string(other))
		var conflict identity.ConflictError
		if _, err := g.r.AcquireRetiringLifecycle(ctx, string(other), [16]byte{181}, reused, writer); !errors.As(err, &conflict) || messages(string(other)) != 0 || retirementAudits(string(other)) != 0 {
			t.Fatal("reused command was not refused as a conflict", err)
		}
		if state, _ := epochRow(string(other), g.l.state.epoch); state != "healthy" {
			t.Fatal("refused acquisition retired the epoch", state)
		}
	})

	t.Run("plain-acquire-unchanged", func(t *testing.T) {
		f, _, tenant := healthyPublishedEpoch(t, ctx, journal, writer, 167)
		expire(string(tenant))
		if _, err := f.r.Acquire(ctx, string(tenant), [16]byte{178}); err != nil {
			t.Fatal(err)
		}
		if state, revision := epochRow(string(tenant), f.l.state.epoch); state != "retired" || revision != "1" || messages(string(tenant)) != 0 {
			t.Fatal("plain acquisition emitted a withdrawal", state, revision)
		}
	})
}
