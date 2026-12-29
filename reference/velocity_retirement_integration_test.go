//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

// After the native store expires, an attempt left pending blocks velocity
// recovery for its tenant: no current activation can prove its receipt. The
// operator's retention worker retires it once it is older than the prune age,
// with an audit row, and recovery then succeeds.
func TestReferenceVelocityRecoveryResumesAfterThePruneRetiresAPendingAttempt(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	f := newLiveStores(t, ctx)
	if err := f.stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	// The retention worker belongs to a composed feature graph; the OTP graph
	// is the smallest one, and its velocity tenant is the tenant under test.
	config, deps, deliveryWorker := otpGraphConfiguration(t, f.config)
	config.Velocity.LeaseDuration, config.Velocity.RecoveryTimeout = 2*time.Second, 1500*time.Millisecond
	tenant := config.Velocity.Tenants[0]
	deps.PostgreSQL = f.pool
	stores, err := reference.ComposeStores(config, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	prune, err := stores.VelocityPruneMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	installOTPGraphFixture(t, ctx, f, stores)
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespaced, err := backend.ForNamespace(reference.VelocityPruneMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(prune, namespaced)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("velocity prune history", err)
	}
	// activate seeds only the historical empty-cut age of the replaying epoch;
	// expiry, lease, cut, publication and activation stay real.
	activate := func() (risk.CounterStore, error) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE tenant_id=$1 AND state='replaying'`, tenant); err != nil {
			t.Fatal(err)
		}
		var expiry, now time.Time
		if err := f.pool.Raw().QueryRow(ctx, `SELECT max(lease_expires_at),clock_timestamp() FROM risk_store.velocity_epochs WHERE tenant_id=$1`, tenant).Scan(&expiry, &now); err != nil {
			t.Fatal(err)
		}
		wait(ctx, t, expiry.Sub(now)+20*time.Millisecond)
		return stores.RecoverVelocity(ctx, tenant)
	}
	if store, err := stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
		t.Fatal("fresh origin fabricated current coverage")
	}
	store, err := activate()
	if err != nil {
		t.Fatal("original activation", err)
	}
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: config.Velocity.Native.Policy, Keys: config.Velocity.Native.Keys, Store: store, Clock: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	command, err := coordinator.Prepare(risk.Context{Tenant: tenant, Operation: "identity.password.signin", Attempt: "abandoned-after-expiry"}, risk.Subject{Network: "192.0.2.1", Device: "configured-device", IdentifierDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, risk.BeforeCredential)
	if err != nil {
		t.Fatal(err)
	}
	// The native commit lands; its durable retention rolls back, so the
	// journal row stays pending and no retry ever resolves it.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION risk_store.reject_retirement_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'injected terminal retention rollback'; END$$; CREATE TRIGGER reject_retirement_snapshot BEFORE INSERT ON risk_store.velocity_snapshots FOR EACH ROW EXECUTE FUNCTION risk_store.reject_retirement_snapshot()`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Mutate(ctx, command); err == nil {
		t.Fatal("the injected retention rollback did not leave the attempt pending")
	}
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reject_retirement_snapshot ON risk_store.velocity_snapshots; DROP FUNCTION risk_store.reject_retirement_snapshot()`); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.velocity_attempts WHERE tenant_id=$1 AND outcome='pending'`, tenant).Scan(&pending); err != nil || pending != 1 {
		t.Fatal("the fixture did not leave one pending attempt", pending, err)
	}
	// Once the native activation expires, the pending attempt blocks recovery,
	// including after the replaying epoch's coverage age is seeded.
	for range 2 {
		if _, err := activate(); err == nil {
			t.Fatal("recovery succeeded over an unresolved pending attempt")
		}
	}
	// The operator's scheduled retention worker retires it past the prune age.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_attempts SET prepared_at=prepared_at-interval '3 hours',recorded_at=recorded_at-interval '3 hours' WHERE tenant_id=$1`, tenant); err != nil {
		t.Fatal(err)
	}
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, deliveryWorker)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	worker, err := features.VelocityRetention()
	if err != nil {
		t.Fatal(err)
	}
	if result, err := worker.Prune(ctx, identity.TenantID(tenant), 8); err != nil || result.Pruned < 1 || result.Remaining {
		t.Fatal("the retention worker did not retire the pending attempt", result, err)
	}
	var retired int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.velocity_retirements WHERE tenant_id=$1 AND outcome='pending' AND operation='identity.password.signin'`, tenant).Scan(&retired); err != nil || retired != 1 {
		t.Fatal("the retirement was not audited", retired, err)
	}
	if _, err := activate(); err != nil {
		t.Fatal("recovery did not resume after the retirement", err)
	}
}
