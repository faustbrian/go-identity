//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

var _ RiskEpochPublicationLifecycleWriter = (*identityoutbox.Contributor)(nil)

func installPublicationLifecycle(t *testing.T, ctx context.Context, c VelocityJournalConfig) {
	t.Helper()
	base := VelocityActivationMigrationSource{Base: VelocityPublicationMigrationSource{Base: VelocityCoverageMigrationSource{Base: VelocityAppliedMigrationSource{Base: VelocityReplayMigrationSource{Base: VelocityIntegrityMigrationSource{Base: VelocityIntentMigrationSource{Base: VelocityMigrationSource{Base: CounterMigrationSource{Base: ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: "risk_store", Version: 20}, Version: 21}, Version: 22}, Version: 23}, Version: 24}, Version: 25}, Version: 26}, Version: 27}, Version: 28}, Version: 29}, Version: 30}, Version: 31}
	old, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h, err := (VelocityPublicationLifecycleMigrationSource{Base: base, Version: 32}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range h[len(old):] {
		tx, err := c.Pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, m.UpSQL()); err != nil {
			velocityRollback(tx)
			t.Fatal("native lifecycle expansion", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	files := outboxpg.Migrations()
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		wire, err := fs.ReadFile(files, entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Pool.Raw().Exec(ctx, strings.Split(string(wire), "-- +migrations Down")[0]); err != nil {
			t.Fatal("actual generic outbox migration", err)
		}
	}
	db := stdlib.OpenDB(*c.Pool.Raw().Config().ConnConfig)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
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
		t.Fatal("actual canonical outbox migrations/index", err)
	}
}

func TestPublicationLifecycleUsesActualNativeTransactionAndOutbox(t *testing.T) {
	ctx, config, dsn, databaseName := velocityUnavailableAuditFixture(t)
	installPublicationLifecycle(t, ctx, config)
	writer, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	for index, mode := range []string{"commit-and-replay", "audit-failure", "outbox-failure", "native-failure", "lost-commit-ack", "foreign-owner", "stale-lease", "cancelled", "overflow", "default-unchanged", "pruned-replay", "immutable-tombstone", "missing-migration"} {
		t.Run(mode, func(t *testing.T) {
			selected := config
			var fault *commitAckFault
			if mode == "lost-commit-ack" {
				selected.Pool, fault = newCommitAckPool(t, ctx, dsn, databaseName, nil)
			}
			journal, err := NewVelocityJournal(selected)
			if err != nil {
				t.Fatal(err)
			}
			command, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			// Native acknowledgement/provenance is simulated; PG transaction,
			// audit, true revision and production outbox adapter are real.
			f := prepareVelocityPublicationAudit(t, ctx, journal, string(command), [16]byte{byte(index + 101)})
			attribution := VelocityPublicationAuditInput{CommandID: command, CorrelationID: command, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)}
			audit, err := f.r.PreparePublicationAudit(ctx, f.l, f.owned, f.cut, f.closed, f.published, attribution)
			if err != nil {
				t.Fatal(err)
			}
			original, err := f.r.PreparePublicationLifecycle(ctx, audit, writer)
			if err != nil {
				t.Fatal(err)
			}
			epoch := func() string {
				t.Helper()
				var raw string
				if err := config.Pool.Raw().QueryRow(ctx, `SELECT to_jsonb(e)::text FROM risk_store.velocity_epochs e WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, string(command), journal.state.namespace, f.l.state.epoch[:]).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				return raw
			}
			count := func(table string) int {
				t.Helper()
				var n int
				var query string
				switch table {
				case "audit":
					query = `SELECT count(*) FROM audit.records WHERE record_id=$1`
				case "outbox":
					query = `SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1`
				case "binding":
					query = `SELECT count(*) FROM public.identity_outbox_bindings WHERE canonical_event_id=$1`
				default:
					t.Fatal("unknown fixed test table")
				}
				value := string(command)
				if table == "audit" {
					value = audit.EventID()
				}
				if table == "binding" {
					value = string(original.EventID())
				}
				if err := config.Pool.Raw().QueryRow(ctx, query, value).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			if mode == "audit-failure" || mode == "outbox-failure" {
				table := "audit.records"
				name := "audit.fail_epoch_lifecycle"
				if mode == "outbox-failure" {
					table = "public.outbox_messages"
					name = "public.fail_epoch_lifecycle"
				}
				if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION `+name+`() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'synthetic canonical publication rollback'; END$$; CREATE TRIGGER fail_epoch_lifecycle BEFORE INSERT ON `+table+` FOR EACH ROW EXECUTE FUNCTION `+name+`()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER fail_epoch_lifecycle ON `+table+`; DROP FUNCTION `+name+`()`); err != nil {
						t.Error(err)
					}
				}()
			}
			if mode == "native-failure" {
				if _, err := config.Pool.Raw().Exec(ctx, `CREATE FUNCTION risk_store.fail_epoch_publication() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF EXISTS(SELECT 1 FROM public.outbox_messages WHERE metadata->>'identity.command_id'=NEW.tenant_id AND topic='risk_valkey.epoch_published.v1') THEN RAISE EXCEPTION 'synthetic native failure after actual outbox'; END IF; RETURN NEW; END$$; CREATE TRIGGER fail_epoch_publication BEFORE UPDATE ON risk_store.velocity_epochs FOR EACH ROW WHEN(NEW.publication_id IS NOT NULL) EXECUTE FUNCTION risk_store.fail_epoch_publication()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := config.Pool.Raw().Exec(ctx, `DROP TRIGGER fail_epoch_publication ON risk_store.velocity_epochs; DROP FUNCTION risk_store.fail_epoch_publication()`); err != nil {
						t.Error(err)
					}
				}()
			}
			if mode == "stale-lease" {
				if _, err := f.r.Renew(ctx, f.l); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "overflow" {
				if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET lifecycle_revision=18446744073709551615,publication_lifecycle_event_id=$4 WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, string(command), journal.state.namespace, f.l.state.epoch[:], f.l.state.epoch[:]); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "default-unchanged" {
				if err := f.r.ConfirmPublicationAudited(ctx, audit); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "missing-migration" {
				if _, err := config.Pool.Raw().Exec(ctx, `ALTER TABLE risk_store.velocity_epochs DROP COLUMN lifecycle_revision,DROP COLUMN publication_lifecycle_event_id`); err != nil {
					t.Fatal(err)
				}
			}
			before := epoch()
			if fault != nil {
				fault.velocityPublication.Store(&f.l.state.epoch)
			}
			switch mode {
			case "cancelled":
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				err = f.r.ConfirmPublicationLifecycle(cancelled, original)
				if !errors.Is(err, context.Canceled) {
					t.Fatal("lost lifecycle cancellation", err)
				}
			case "foreign-owner":
				foreign, createErr := NewVelocityRecovery(VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: 20 * time.Second, JournalIssuer: f.r.state.journalIssuer, NativeVerifier: f.r.state.nativeVerifier})
				if createErr != nil {
					t.Fatal(createErr)
				}
				err = foreign.ConfirmPublicationLifecycle(ctx, original)
			default:
				err = f.r.ConfirmPublicationLifecycle(ctx, original)
			}
			if mode == "audit-failure" || mode == "outbox-failure" || mode == "native-failure" || mode == "foreign-owner" || mode == "stale-lease" || mode == "cancelled" || mode == "overflow" || mode == "default-unchanged" || mode == "missing-migration" {
				wantAudit := 0
				if mode == "default-unchanged" {
					wantAudit = 1
				}
				if err == nil || before != epoch() || count("audit") != wantAudit || count("outbox") != 0 || count("binding") != 0 {
					t.Fatal("denial committed a native/audit/outbox/revision prefix", err)
				}
				if mode == "missing-migration" {
					if err := f.r.ConfirmPublicationAudited(ctx, audit); err != nil || count("outbox") != 0 {
						t.Fatal("optional schema broke audit-only default", err)
					}
				}
				return
			}
			if fault != nil {
				var unknown identity.UnknownCommitError
				if !errors.As(err, &unknown) || unknown.CommandID != command || fault.hits.Load() != 1 {
					t.Fatal("lost COMMIT ack fabricated canonical outcome", err)
				}
				fault.velocityPublication.Store(nil)
			} else if err != nil {
				t.Fatal("actual native canonical publication failed", err)
			}
			if count("audit") != 1 || count("outbox") != 1 || count("binding") != 1 {
				t.Fatal("actual audit/outbox did not commit with native publication")
			}
			var raw []byte
			var effect string
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT id,payload FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1`, string(command)).Scan(&effect, &raw); err != nil {
				t.Fatal(err)
			}
			e, err := identity.ParseLifecycleEnvelopeV1(raw)
			if err != nil {
				t.Fatal("outbox did not retain actual canonical CBOR", err)
			}
			s := e.Record()
			var confirmed time.Time
			var revision, state string
			var healthy *time.Time
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT publication_confirmed_at,lifecycle_revision::text,state,healthy_at FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND namespace_digest=$2 AND epoch=$3`, string(command), journal.state.namespace, f.l.state.epoch[:]).Scan(&confirmed, &revision, &state, &healthy); err != nil {
				t.Fatal(err)
			}
			if s.Schema != identity.LifecycleRiskEpochPublishedV1 || s.EventID != original.EventID() || s.AggregateID != identity.SubjectID(base64.RawURLEncoding.EncodeToString(f.l.state.epoch[:])) || s.AggregateVersion != 1 || s.EpochPublished.BeforeVersion != 0 || s.CommandID != command || s.TenantID != identity.TenantID(command) || s.OccurredAtMicroseconds != confirmed.UnixMicro() || revision != "1" || state != "replaying" || healthy != nil || effect == string(s.EventID) || effect == string(command) {
				t.Fatal("canonical event invented time/version/identity or healthy admission")
			}
			before = epoch()
			if mode == "pruned-replay" || mode == "immutable-tombstone" {
				if _, err := config.Pool.Raw().Exec(ctx, `DELETE FROM public.outbox_messages WHERE id=$1`, effect); err != nil {
					t.Fatal(err)
				}
				if mode == "immutable-tombstone" {
					_, err := config.Pool.Raw().Exec(ctx, `DELETE FROM public.identity_outbox_bindings WHERE effect_id=$1`, effect)
					violation, ok := errors.AsType[*pgconn.PgError](err)
					if !ok || violation.Code != "23514" {
						t.Fatal("retained binding deletion did not fail at its real immutable owner", err)
					}
				}
				err = f.r.ConfirmPublicationLifecycle(ctx, original)
				if err != nil || count("outbox") != 0 || count("binding") != 1 || before != epoch() || count("audit") != 1 {
					t.Fatal("canonical replay resurrected payload or accepted lost tombstone", err)
				}
				return
			}
			if err := f.r.ConfirmPublicationLifecycle(ctx, original); err != nil || before != epoch() || count("outbox") != 1 || count("binding") != 1 {
				t.Fatal("original lifecycle replay changed native/outbox outcome", err)
			}
			var replay []byte
			if err := config.Pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE id=$1`, effect).Scan(&replay); err != nil || !bytes.Equal(raw, replay) {
				t.Fatal("replay changed canonical bytes", err)
			}
			fresh, err := f.r.PreparePublicationLifecycle(ctx, audit, writer)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.r.ConfirmPublicationLifecycle(ctx, fresh); err == nil || count("outbox") != 1 || before != epoch() {
				t.Fatal("fresh lifecycle event invented a second publication", err)
			}
			if mode == "commit-and-replay" {
				renewed, err := f.r.Renew(ctx, f.l)
				if err != nil {
					t.Fatal(err)
				}
				if renewed.state.generation != f.l.state.generation || renewed.state.epoch != f.l.state.epoch {
					t.Fatal("renewal changed epoch/generation in monotonic-version witness")
				}
				owned, err := f.r.OwnedLease(ctx, renewed)
				if err != nil {
					t.Fatal(err)
				}
				cut, err := f.r.PrepareCoveredClosure(ctx, renewed)
				if err != nil {
					t.Fatal(err)
				}
				exported, err := f.r.OwnedClosure(ctx, renewed, owned, cut)
				if err != nil {
					t.Fatal(err)
				}
				publication, err := f.native.AcknowledgePublication(ctx, owned, exported)
				if err != nil {
					t.Fatal(err)
				}
				nextCommand, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				nextAudit, err := f.r.PreparePublicationAudit(ctx, renewed, owned, cut, exported, publication, VelocityPublicationAuditInput{CommandID: nextCommand, CorrelationID: nextCommand, WorkerActorID: identity.SubjectID(command), PolicyID: string(command)})
				if err != nil {
					t.Fatal(err)
				}
				next, err := f.r.PreparePublicationLifecycle(ctx, nextAudit, writer)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.r.ConfirmPublicationLifecycle(ctx, next); err != nil {
					t.Fatal("next real native publication failed", err)
				}
				var nextRaw []byte
				if err := config.Pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.command_id'=$1`, string(nextCommand)).Scan(&nextRaw); err != nil {
					t.Fatal(err)
				}
				nextEnvelope, err := identity.ParseLifecycleEnvelopeV1(nextRaw)
				if err != nil {
					t.Fatal(err)
				}
				ns := nextEnvelope.Record()
				if ns.AggregateID != s.AggregateID || ns.AggregateVersion != 2 || ns.EpochPublished.BeforeVersion != 1 || ns.EventID == s.EventID || ns.CommandID != nextCommand {
					t.Fatal("epoch revision did not advance independently of unchanged generation")
				}
				if err := f.r.ConfirmPublicationLifecycle(ctx, original); err == nil {
					t.Fatal("stale predecessor lifecycle custody affected successor publication")
				}
			}
		})
	}
}
