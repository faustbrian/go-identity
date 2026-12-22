//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// A later recovery of the same tenant retires the published epoch and, with
// the unavailable lifecycle selected, withdraws it once through the real
// outbox with its retire_epoch audit. Recovery waits for the canonical outbox
// index rather than failing mid-acquisition.
func TestReferenceVelocityUnavailableLifecycleWithdrawsRetiredEpoch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	f := newLiveStores(t, ctx)
	if err := f.stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	config := f.config
	config.Velocity.LeaseDuration, config.Velocity.RecoveryTimeout = 2*time.Second, 1500*time.Millisecond
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	tenant := string(id)
	config.Velocity.Tenants = []string{tenant}
	const actor identity.SubjectID = "AgICAgICAgICAgICAgICAg"
	config.Velocity.PublicationLifecycle = &reference.VelocityPublicationLifecycleConfiguration{WorkerActorID: actor, PolicyID: "AwMDAwMDAwMDAwMDAwMDAw", UnavailableLifecycle: true}
	compose := func() reference.StoreSet {
		t.Helper()
		stores, err := reference.ComposeStores(config, reference.ReferenceDependencies{PostgreSQL: f.pool})
		if err != nil {
			t.Fatal("unavailable lifecycle composition", err)
		}
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			_ = stores.Close(bounded)
		})
		return stores
	}
	stores := compose()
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
			reference.VelocityUnavailableLifecycleMigrationNamespace: stores.VelocityUnavailableLifecycleMigrationSource(),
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
	if store, err := stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
		t.Fatal("missing withdrawal migrations enabled recovery")
	}
	install(reference.VelocityUnavailableLifecycleMigrationNamespace)
	if store, err := stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
		t.Fatal("fresh origin fabricated full-window coverage")
	}
	// Established historical-origin fixture data, not a natural-hour warmup.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'`); err != nil {
		t.Fatal(err)
	}
	waitLease := func() {
		t.Helper()
		var expires, now time.Time
		if err := f.pool.Raw().QueryRow(ctx, `SELECT max(lease_expires_at),clock_timestamp() FROM risk_store.velocity_epochs WHERE tenant_id=$1`, tenant).Scan(&expires, &now); err != nil {
			t.Fatal(err)
		}
		wait(ctx, t, expires.Sub(now)+20*time.Millisecond)
	}
	waitLease()
	setIndexValid := func(valid bool) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE pg_catalog.pg_index SET indisvalid=$1 WHERE indexrelid='public.identity_outbox_canonical_event_id'::regclass`, valid); err != nil {
			t.Fatal(err)
		}
	}
	// At the warm-up recovery nothing needs withdrawing, so only the
	// readiness gate can refuse it: an invalid canonical outbox index must.
	epochSnapshot := func() string {
		t.Helper()
		var snapshot string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(string_agg(encode(epoch,'hex')||':'||state||':'||generation::text,',' ORDER BY epoch),'') FROM risk_store.velocity_epochs WHERE tenant_id=$1`, tenant).Scan(&snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	before := epochSnapshot()
	setIndexValid(false)
	if store, err := stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
		t.Fatal("invalid canonical outbox index enabled the warm-up recovery")
	}
	// The gate refuses before acquisition: no epoch was retired or acquired.
	if after := epochSnapshot(); after != before {
		t.Fatal("refused warm-up recovery acquired or retired an epoch", before, after)
	}
	setIndexValid(true)
	// An unvalidated withdrawal constraint refuses recovery too.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE pg_catalog.pg_constraint SET convalidated=false WHERE conname='velocity_epoch_unavailable_lifecycle_valid'`); err != nil {
		t.Fatal(err)
	}
	if store, err := stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
		t.Fatal("unvalidated withdrawal constraint enabled recovery")
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE pg_catalog.pg_constraint SET convalidated=true WHERE conname='velocity_epoch_unavailable_lifecycle_valid'`); err != nil {
		t.Fatal(err)
	}
	if store, err := stores.RecoverVelocity(ctx, tenant); err != nil || store == nil {
		t.Fatal("first published recovery did not activate", err)
	}
	var first []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT epoch FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND state='healthy'`, tenant).Scan(&first); err != nil {
		t.Fatal(err)
	}
	withdrawals := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1 AND topic='risk_valkey.epoch_unavailable.v1'`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if withdrawals() != 0 {
		t.Fatal("retiring the unpublished warmup epoch emitted a withdrawal")
	}
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	waitLease()
	next := compose()

	// An invalid canonical outbox index refuses recovery before acquisition.
	setIndexValid(false)
	if store, err := next.RecoverVelocity(ctx, tenant); err == nil || store != nil {
		t.Fatal("invalid canonical outbox index enabled recovery")
	}
	setIndexValid(true)
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND epoch=$2`, tenant, first).Scan(&state); err != nil || state != "healthy" || withdrawals() != 0 {
		t.Fatal("refused recovery retired or withdrew the published epoch", state, err)
	}

	if store, err := next.RecoverVelocity(ctx, tenant); err != nil || store == nil {
		t.Fatal("retiring recovery did not activate", err)
	}
	var revision string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state,lifecycle_revision::text FROM risk_store.velocity_epochs WHERE tenant_id=$1 AND epoch=$2`, tenant, first).Scan(&state, &revision); err != nil || state != "retired" || revision != "2" || withdrawals() != 1 {
		t.Fatal("published epoch was not withdrawn once at retirement", state, revision, withdrawals())
	}
	var wire, auditWire []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT payload FROM public.outbox_messages WHERE metadata->>'identity.tenant_id'=$1 AND topic='risk_valkey.epoch_unavailable.v1'`, tenant).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	event, err := identity.ParseLifecycleEnvelopeV1(wire)
	s := event.Record()
	if err != nil || s.AggregateID != identity.SubjectID(base64.RawURLEncoding.EncodeToString(first)) || s.AggregateVersion != 2 || s.EpochUnavailable.BeforeVersion != 1 || s.Actor.ID != actor {
		t.Fatal("withdrawal is not the retired epoch's next transition", err)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE tenant_id=$1 AND action='identity.risk_valkey.retire_epoch'`, tenant).Scan(&auditWire); err != nil {
		t.Fatal("retirement audit missing", err)
	}
	record, err := audit.ParseCanonicalJSON(auditWire, audit.DefaultLimits())
	if err != nil || record.Attributes()["command.id"] != string(s.CommandID) || record.Actor().ID() != string(actor) || record.Subject().ID() != string(s.AggregateID) {
		t.Fatal("retirement audit does not join the withdrawal's command", err)
	}
}
