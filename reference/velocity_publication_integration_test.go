//go:build integration

package reference_test

import (
	"context"
	"io/fs"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferenceVelocityCanonicalPublicationUsesActualNativeTransaction(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	f := newLiveStores(t, ctx)
	if err := f.stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	config := f.config
	config.Velocity.LeaseDuration, config.Velocity.RecoveryTimeout = 2*time.Second, 1500*time.Millisecond
	config.Velocity.Tenants = nil
	for range 3 {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		config.Velocity.Tenants = append(config.Velocity.Tenants, string(id))
	}
	const actor identity.SubjectID = "AgICAgICAgICAgICAgICAg"
	const policy = "AwMDAwMDAwMDAwMDAwMDAw"
	config.Velocity.PublicationLifecycle = &reference.VelocityPublicationLifecycleConfiguration{WorkerActorID: actor, PolicyID: policy}
	stores, err := reference.ComposeStores(config, reference.ReferenceDependencies{PostgreSQL: f.pool})
	if err != nil {
		t.Fatal("explicit canonical publication composition", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	if store, err := stores.RecoverVelocity(ctx, config.Velocity.Tenants[0]); err == nil || store != nil {
		t.Fatal("missing canonical native migrations enabled recovery")
	}
	var epochs int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.velocity_epochs`).Scan(&epochs); err != nil || epochs != 0 {
		t.Fatal("readiness denial mutated primary/native recovery", err)
	}
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal("native audit role preflight", err)
	}
	for _, owner := range []struct {
		namespace string
		source    migrations.Source
	}{
		{"audit", referenceVelocityFiles(t, auditpg.Migrations())},
		{"outbox", referenceVelocityFiles(t, outboxpg.Migrations())},
		{"identity_outbox", identityoutbox.CanonicalLifecycleMigrationSource{}},
		{reference.VelocityPublicationLifecycleMigrationNamespace, stores.VelocityPublicationLifecycleMigrationSource()},
	} {
		namespaced, err := backend.ForNamespace(owner.namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(owner.source, namespaced)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("actual selected native migration source", err)
		}
	}
	modules := []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity"}
	checked, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil || len(checked.Statuses) != len(modules) {
		t.Fatal("actual native histories unavailable in Reference catalog", err)
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != reference.MigrationCompatible {
			t.Fatal("actual installed selected migration source not compatible")
		}
	}
	for _, tenant := range config.Velocity.Tenants {
		if store, err := stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
			t.Fatal("fresh origin fabricated full-window coverage")
		}
	}
	// This is established historical-origin fixture data, not a natural-hour
	// warmup claim. Current lease expiry and every later receipt remain genuine.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'`); err != nil {
		t.Fatal(err)
	}
	var expires, now time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(lease_expires_at),clock_timestamp() FROM risk_store.velocity_epochs`).Scan(&expires, &now); err != nil {
		t.Fatal(err)
	}
	wait(ctx, t, expires.Sub(now)+20*time.Millisecond)
	for index, mode := range []string{"commit-and-admit", "audit-reject", "outbox-reject"} {
		t.Run(mode, func(t *testing.T) {
			tenant := config.Velocity.Tenants[index]
			if mode != "commit-and-admit" {
				table, schema := "records", "audit"
				if mode == "outbox-reject" {
					table, schema = "outbox_messages", "public"
				}
				if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION `+schema+`.reject_velocity_publication() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'synthetic canonical publication denial'; END$$; CREATE TRIGGER reject_velocity_publication BEFORE INSERT ON `+schema+`.`+table+` FOR EACH ROW EXECUTE FUNCTION `+schema+`.reject_velocity_publication()`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reject_velocity_publication ON `+schema+`.`+table+`; DROP FUNCTION `+schema+`.reject_velocity_publication()`); err != nil {
						t.Error(err)
					}
				}()
			}
			store, recoverErr := stores.RecoverVelocity(ctx, tenant)
			var state, revision string
			var confirmed, healthy, activated *time.Time
			if err := f.pool.Raw().QueryRow(ctx, `SELECT state,lifecycle_revision::text,publication_confirmed_at,healthy_at,activated_at FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND state<>'retired'`, tenant).Scan(&state, &revision, &confirmed, &healthy, &activated); err != nil {
				t.Fatal(err)
			}
			var audits, events int
			if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.records WHERE tenant_id=$1),(SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1)`, tenant).Scan(&audits, &events); err != nil {
				t.Fatal(err)
			}
			if mode != "commit-and-admit" {
				if recoverErr == nil || store != nil || confirmed != nil || healthy != nil || activated != nil || state != "replaying" || revision != "0" || audits != 0 || events != 0 {
					t.Fatal("audit/outbox rejection published activation, event or store", recoverErr)
				}
				return
			}
			if recoverErr != nil || store == nil || confirmed == nil || healthy == nil || activated == nil || state != "healthy" || revision != "1" || audits != 1 || events != 1 {
				t.Fatal("selected actual recovery did not atomically publish and activate", recoverErr)
			}
			var wire, auditWire []byte
			if err := f.pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1`, tenant).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			if err := f.pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE tenant_id=$1`, tenant).Scan(&auditWire); err != nil {
				t.Fatal(err)
			}
			event, err := identity.ParseLifecycleEnvelopeV1(wire)
			if err != nil {
				t.Fatal(err)
			}
			record, err := audit.ParseCanonicalJSON(auditWire, audit.DefaultLimits())
			if err != nil || record.Action() != "identity.risk_valkey.publish_epoch" || record.Attributes()["command.id"] != string(event.Record().CommandID) || event.Record().Actor.ID != actor || event.Record().TenantID != identity.TenantID(tenant) || event.Record().OccurredAtMicroseconds != confirmed.UnixMicro() || event.Record().AggregateVersion != 1 || event.Record().EpochPublished.BeforeVersion != 0 {
				t.Fatal("Reference replaced native original attribution/time/revision", err)
			}
			coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: config.Velocity.Native.Policy, Keys: config.Velocity.Native.Keys, Store: store, Clock: time.Now, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			command, err := coordinator.Prepare(risk.Context{Tenant: tenant, Operation: "identity.password.signin", Attempt: "canonical-reference-admission"}, risk.Subject{Network: "192.0.2.1", Device: "configured-device", IdentifierDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, risk.BeforeCredential)
			if err != nil {
				t.Fatal(err)
			}
			result, err := coordinator.Mutate(ctx, command)
			if err != nil || result.Outcome != risk.CounterCommitted || result.Signal.State != risk.SignalClean {
				t.Fatal("selected native publication did not unlock actual current admission", err)
			}
		})
	}
}

func referenceVelocityFiles(t *testing.T, files fs.FS) migrations.Source {
	t.Helper()
	source, err := migrations.NewFSSource(fixtureMigrationFiles{files: files}, ".")
	if err != nil {
		t.Fatal(err)
	}
	return source
}
