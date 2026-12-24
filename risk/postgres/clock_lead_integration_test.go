//go:build integration

package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// applyClockLeadStages commits each staged migration in its own transaction,
// as the runner must.
func applyClockLeadStages(t *testing.T, ctx context.Context, pool *database.Pool, source migrations.Source) {
	t.Helper()
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, m.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("clock lead stage", m.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// databaseNowPlus returns PostgreSQL's clock_timestamp() plus lead, the
// application clock of a host whose clock leads the database.
func databaseNowPlus(t *testing.T, ctx context.Context, pool *database.Pool, lead time.Duration) time.Time {
	t.Helper()
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now.Add(lead).UTC().Truncate(time.Microsecond)
}

// A counter charge prepared on an application clock 100ms ahead of PostgreSQL
// reaches the counter_charges INSERT (risk/postgres/counter.go). The original
// prepared_at<=observed_at check refuses it; the staged clock-lead swap admits
// it and records prepared_at after observed_at.
func testCounterChargeClockLead(t *testing.T, ctx context.Context, pool *database.Pool, native *Repository, prepare func(*Repository, string, ...time.Time) (*identitypostgres.Coordinator, identity.CommandBinding, identity.Command, identitypostgres.CommandPlan)) {
	t.Helper()
	reserve := func(tenant string) error {
		coord, b, c, p := prepare(native, tenant, databaseNowPlus(t, ctx, pool, 100*time.Millisecond))
		_, _, err := coord.ReserveCommand(ctx, b, c, p)
		return err
	}
	if err := reserve("clock-lead-before-swap"); err == nil {
		t.Fatal("original prepared_at<=observed_at check admitted a preparation ahead of the database")
	}
	applyClockLeadStages(t, ctx, pool, CounterChargeClockLeadMigrationSource{Schema: "risk_store", Version: 900})
	if err := reserve("clock-lead-after-swap"); err != nil {
		t.Fatal("charge prepared 100ms ahead of the database denied after the swap", err)
	}
	var leads bool
	if err := pool.Raw().QueryRow(ctx, `SELECT bool_and(prepared_at>observed_at) FROM risk_store.counter_charges WHERE tenant_id='clock-lead-after-swap'`).Scan(&leads); err != nil || !leads {
		t.Fatal("charge did not record a preparation ahead of its observation", err)
	}
	// The database clock leading the application clock was always admitted.
	coordAhead, bAhead, cAhead, pAhead := prepare(native, "clock-lead-database-ahead", databaseNowPlus(t, ctx, pool, -2*time.Second))
	if _, _, err := coordAhead.ReserveCommand(ctx, bAhead, cAhead, pAhead); err != nil {
		t.Fatal("charge prepared 2s behind the database denied", err)
	}
	coord, b, c, p := prepare(native, "clock-lead-beyond", databaseNowPlus(t, ctx, pool, identity.MaximumStampLead+time.Second))
	if _, _, err := coord.ReserveCommand(ctx, b, c, p); err == nil {
		t.Fatal("charge prepared beyond the stamp lead admitted")
	}
}

// A velocity attempt prepared on an application clock 100ms ahead of
// PostgreSQL reaches the velocity_attempts INSERT (velocity_journal.go). The
// original recorded_at>=prepared_at check refuses it; the swap admits it.
func testVelocityAttemptClockLead(t *testing.T, ctx context.Context, pool *database.Pool, cfg VelocityJournalConfig) {
	t.Helper()
	journal, err := NewVelocityJournal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	record := func(attempt string, lead time.Duration) error {
		prepared := databaseNowPlus(t, ctx, pool, lead)
		coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: cfg.Policy, Keys: cfg.Keys, Store: neverVelocityStore{}, Clock: func() time.Time { return prepared }, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		command, err := coordinator.Prepare(risk.Context{Tenant: "clock-lead-tenant", Operation: "identity.password.signin", Attempt: attempt}, risk.Subject{Network: "2001:db8::7", Device: "clock-lead-device", IdentifierDigest: strings.Repeat("b", 64)}, risk.BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		_, err = journal.RecordAttempt(ctx, command)
		return err
	}
	if err := record("before-swap", 100*time.Millisecond); err == nil {
		t.Fatal("original recorded_at>=prepared_at check admitted a preparation ahead of the database")
	}
	applyClockLeadStages(t, ctx, pool, VelocityAttemptClockLeadMigrationSource{Schema: "risk_store", Version: 900})
	if err := record("after-swap", 100*time.Millisecond); err != nil {
		t.Fatal("attempt prepared 100ms ahead of the database denied after the swap", err)
	}
	var leads bool
	if err := pool.Raw().QueryRow(ctx, `SELECT bool_and(prepared_at>recorded_at) FROM risk_store.velocity_attempts WHERE tenant_id='clock-lead-tenant'`).Scan(&leads); err != nil || !leads {
		t.Fatal("attempt did not record a preparation ahead of its recording", err)
	}
	if err := record("database-ahead", -2*time.Second); err != nil {
		t.Fatal("attempt prepared 2s behind the database denied", err)
	}
	if err := record("beyond", identity.MaximumStampLead+time.Second); err == nil {
		t.Fatal("attempt prepared beyond the stamp lead admitted")
	}
}
