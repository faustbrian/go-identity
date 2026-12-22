//go:build integration

package reference_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// The Reference records the recovering lease generation's replay completion
// and its canonical event through the real outbox contributor in the covered
// closure, and refuses recovery while the lineage index is not valid.
func TestReferenceVelocityReplayCompletionUsesActualOutbox(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	f := newLiveStores(t, ctx)
	if err := f.stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	config := f.config
	config.Velocity.LeaseDuration, config.Velocity.RecoveryTimeout = 2*time.Second, 1500*time.Millisecond
	config.Velocity.Tenants = nil
	for range 2 {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		config.Velocity.Tenants = append(config.Velocity.Tenants, string(id))
	}
	const actor identity.SubjectID = "AgICAgICAgICAgICAgICAg"
	config.Velocity.PublicationLifecycle = &reference.VelocityPublicationLifecycleConfiguration{WorkerActorID: actor, PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", ReplayCompletion: true}
	stores, err := reference.ComposeStores(config, reference.ReferenceDependencies{PostgreSQL: f.pool})
	if err != nil {
		t.Fatal("replay completion composition", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	install := func(namespaces ...string) {
		t.Helper()
		db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
		defer db.Close()
		backend, err := migrationpg.New(db)
		if err != nil {
			t.Fatal(err)
		}
		sources := map[string]migrations.Source{
			"audit":           referenceVelocityFiles(t, auditpg.Migrations()),
			"outbox":          referenceVelocityFiles(t, outboxpg.Migrations()),
			"identity_outbox": identityoutbox.CanonicalLifecycleMigrationSource{},
			reference.VelocityPublicationLifecycleMigrationNamespace: stores.VelocityPublicationLifecycleMigrationSource(),
			reference.VelocityReplayCompletionMigrationNamespace:     stores.VelocityReplayCompletionMigrationSource(),
		}
		for _, namespace := range namespaces {
			namespaced, err := backend.ForNamespace(namespace)
			if err != nil {
				t.Fatal(err)
			}
			runner, err := migrations.NewRunner(sources[namespace], namespaced)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := runner.Up(ctx); err != nil {
				t.Fatal("actual selected native migration source", namespace, err)
			}
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal("native audit role preflight", err)
	}
	install("audit", "outbox", "identity_outbox", reference.VelocityPublicationLifecycleMigrationNamespace)
	if store, err := stores.RecoverVelocity(ctx, config.Velocity.Tenants[0]); err == nil || store != nil {
		t.Fatal("missing replay completion migrations enabled recovery")
	}
	install(reference.VelocityReplayCompletionMigrationNamespace)
	for _, tenant := range config.Velocity.Tenants {
		if store, err := stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
			t.Fatal("fresh origin fabricated full-window coverage")
		}
	}
	// Established historical-origin fixture data, not a natural-hour warmup.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'`); err != nil {
		t.Fatal(err)
	}
	var expires, now time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(lease_expires_at),clock_timestamp() FROM risk_store.velocity_epochs`).Scan(&expires, &now); err != nil {
		t.Fatal(err)
	}
	wait(ctx, t, expires.Sub(now)+20*time.Millisecond)

	// An invalid lineage index (an interrupted concurrent build) denies recovery.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE pg_catalog.pg_index SET indisvalid=false WHERE indexrelid='risk_store.velocity_epoch_tenant_lineage'::regclass`); err != nil {
		t.Fatal(err)
	}
	if store, err := stores.RecoverVelocity(ctx, config.Velocity.Tenants[1]); err == nil || store != nil {
		t.Fatal("invalid lineage index enabled recovery")
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE pg_catalog.pg_index SET indisvalid=true WHERE indexrelid='risk_store.velocity_epoch_tenant_lineage'::regclass`); err != nil {
		t.Fatal(err)
	}
	// A same-named unique index of the wrong shape is not proof either.
	if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX risk_store.velocity_epoch_tenant_lineage RENAME TO velocity_epoch_tenant_lineage_original;
CREATE UNIQUE INDEX velocity_epoch_tenant_lineage ON risk_store.velocity_epochs(epoch,tenant_id)`); err != nil {
		t.Fatal(err)
	}
	if store, err := stores.RecoverVelocity(ctx, config.Velocity.Tenants[1]); err == nil || store != nil {
		t.Fatal("wrong-shape lineage index enabled recovery")
	}
	if _, err := f.pool.Raw().Exec(ctx, `DROP INDEX risk_store.velocity_epoch_tenant_lineage;
ALTER INDEX risk_store.velocity_epoch_tenant_lineage_original RENAME TO velocity_epoch_tenant_lineage`); err != nil {
		t.Fatal(err)
	}

	tenant := config.Velocity.Tenants[0]
	store, err := stores.RecoverVelocity(ctx, tenant)
	if err != nil || store == nil {
		t.Fatal("selected replay completion recovery did not activate", err)
	}
	var generation string
	var completions, events int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT max(generation)::text FROM risk_store.velocity_replay_completions WHERE tenant_id=$1),(SELECT count(*) FROM risk_store.velocity_replay_completions WHERE tenant_id=$1),(SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1 AND topic='risk_valkey.replay_completed.v1')`, tenant).Scan(&generation, &completions, &events); err != nil {
		t.Fatal(err)
	}
	if completions != 1 || events != 1 {
		t.Fatal("recovery did not record exactly one completion and event", completions, events)
	}
	var wire []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1 AND topic='risk_valkey.replay_completed.v1'`, tenant).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	event, err := identity.ParseLifecycleEnvelopeV1(wire)
	s := event.Record()
	if err != nil || s.Schema != identity.LifecycleRiskReplayCompletedV1 || s.Actor.ID != actor || s.TenantID != identity.TenantID(tenant) ||
		s.AggregateKind != identity.LifecycleAggregateRiskVelocityReplayV1 || strconv.FormatUint(s.AggregateVersion, 10) != generation {
		t.Fatal("Reference replaced the native replay completion attribution", err)
	}
	var stored string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT generation::text FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND state='healthy'`, tenant).Scan(&stored); err != nil || stored != generation {
		t.Fatal("completion generation is not the recovering lease generation", stored, generation, err)
	}
}
