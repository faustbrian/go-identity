//go:build integration

package postgres

import (
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// The durable prune installs without rewriting the table: rows written before
// the default count as recorded at the stored legacy_through, which is
// immutable. Expired windows and aged attempts are pruned with the records
// count kept in step, a live charge holding the scope is never waited on, a
// retry prepared a whole window ago is refused, and the scans are
// index-backed.
func TestDurableCounterPruneRetiresExpiredUserDigests(t *testing.T) {
	ctx, policy, config := durableCounterFixture(t)
	store, err := NewDurableCounterStore(config)
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(at time.Time, attempt string) risk.CounterCommand {
		t.Helper()
		coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: config.Keys, Store: store, Clock: func() time.Time { return at }, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		command, err := coordinator.Prepare(risk.Context{Tenant: "tenant", Operation: "identity.password.signin", Attempt: attempt}, risk.Subject{Network: "127.0.0.1", Device: "browser", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := config.Pool.Raw().Exec(ctx, sql, args...); err != nil {
			t.Fatal(sql, err)
		}
	}
	// A legacy attempt from before the retention history.
	if _, err := store.Mutate(ctx, prepare(time.Now(), "legacy")); err != nil {
		t.Fatal(err)
	}
	steps, err := (DurableCounterPruneMigrationSource{Schema: "risk_store", ColumnVersion: 2, DefaultVersion: 3, AttemptIndex: 4, WindowIndex: 5}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		exec(step.UpSQL())
	}
	var legacyNull bool
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT recorded_at IS NULL FROM risk_store.durable_counter_attempts`).Scan(&legacyNull); err != nil || !legacyNull {
		t.Fatal("the column add backfilled existing rows", err)
	}
	if _, err := config.Pool.Raw().Exec(ctx, `UPDATE risk_store.durable_counter_retention SET legacy_through=legacy_through-interval '1 day'`); err == nil {
		t.Fatal("legacy_through was rewritten")
	}
	if _, err := store.Mutate(ctx, prepare(time.Now(), "fresh")); err != nil {
		t.Fatal(err)
	}
	var stamped int
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.durable_counter_attempts WHERE recorded_at IS NOT NULL`).Scan(&stamped); err != nil || stamped != 1 {
		t.Fatal("new attempts were not stamped by the default", stamped, err)
	}
	// Nothing is old enough yet.
	if result, err := store.Prune(ctx, "tenant", 64); err != nil || result.Pruned != 0 {
		t.Fatal("unexpired history was pruned", result, err)
	}
	latest, retained, err := store.RetainedThrough(ctx, "tenant", time.Now())
	if err != nil || !retained || !latest.After(time.Now()) {
		t.Fatal("retained history not reported", err)
	}
	// Age everything past its window and the prune age, legacy included by
	// moving the stored legacy_through through its own trigger-free path:
	// recreate the fixture's retention row as if migrated two hours ago.
	exec(`ALTER TABLE risk_store.durable_counter_retention DISABLE TRIGGER durable_counter_retention_immutable`)
	exec(`UPDATE risk_store.durable_counter_retention SET legacy_through=legacy_through-interval '3 hours'`)
	exec(`ALTER TABLE risk_store.durable_counter_retention ENABLE TRIGGER durable_counter_retention_immutable`)
	exec(`UPDATE risk_store.durable_counter_attempts SET recorded_at=recorded_at-interval '3 hours' WHERE recorded_at IS NOT NULL`)
	exec(`UPDATE risk_store.durable_counter_windows SET started_at=started_at-interval '2 hours',expires_at=expires_at-interval '2 hours'`)
	// A live charge holding the scope is never waited on.
	writer, err := config.Pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(ctx, `SELECT 1 FROM risk_store.durable_counter_scopes WHERE tenant_id='tenant' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if held, err := store.Prune(ctx, "tenant", 64); err != nil || held.Pruned != 0 || !held.Remaining {
		t.Fatal("prune waited on or ignored a live charge", held, err)
	}
	_ = writer.Rollback(ctx)
	var windows int
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.durable_counter_windows`).Scan(&windows); err != nil || windows == 0 {
		t.Fatal(err)
	}
	result, err := store.Prune(ctx, "tenant", 64)
	if err != nil || result.Pruned != windows+2 || result.Remaining {
		t.Fatal("expired windows and aged attempts were not pruned", result, windows, err)
	}
	var left, aliases int
	var records int64
	if err := config.Pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM risk_store.durable_counter_windows)+(SELECT count(*) FROM risk_store.durable_counter_attempts),
 (SELECT count(*) FROM risk_store.durable_counter_aliases),(SELECT records FROM risk_store.durable_counter_scopes WHERE tenant_id='tenant')`).Scan(&left, &aliases, &records); err != nil || left != 0 || aliases != 0 || records != 0 {
		t.Fatal("prune left user digests or a stale records count", left, aliases, records, err)
	}
	if _, retained, err := store.RetainedThrough(ctx, "tenant", time.Now()); err != nil || retained {
		t.Fatal("retained history remains after the prune", err)
	}
	// A tenant outside the configured tenants holds no durable rows: it prunes
	// nothing and retains nothing, never an error.
	if other, err := store.Prune(ctx, "unlisted-tenant", 8); err != nil || other.Pruned != 0 || other.Remaining {
		t.Fatal("an unlisted tenant was refused", other, err)
	}
	if _, retained, err := store.RetainedThrough(ctx, "unlisted-tenant", time.Now()); err != nil || retained {
		t.Fatal("an unlisted tenant reported retained history", err)
	}
	// A command prepared before a long user step still charges, but one old
	// enough to be a retry of pruned history never charges afresh.
	if _, err := store.Mutate(ctx, prepare(time.Now().Add(-10*time.Minute), "slow")); err != nil {
		t.Fatal("a command prepared within the prune age was refused", err)
	}
	var expired VelocityAttemptExpiredError
	if _, err := store.Mutate(ctx, prepare(time.Now().Add(-DurableCounterPruneAge+identity.MaximumStampLead), "stale")); !errors.As(err, &expired) {
		t.Fatal("a stale retry was charged afresh", err)
	}
	// Both scans are index-backed.
	tx, err := config.Pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	for name, query := range map[string]string{
		"risk_durable_window_expiry": `EXPLAIN SELECT operation,phase,dimension,root_key FROM risk_store.durable_counter_windows WHERE namespace='b1' AND tenant_id='tenant' AND expires_at<=now() ORDER BY expires_at,root_key LIMIT 9`,
		"risk_durable_attempt_age":   `EXPLAIN SELECT attempt_digest FROM risk_store.durable_counter_attempts WHERE namespace='b1' AND tenant_id='tenant' AND recorded_at<=now() ORDER BY recorded_at,attempt_digest LIMIT 9`,
	} {
		rows, err := tx.Query(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var line string
			_ = rows.Scan(&line)
			plan = append(plan, line)
		}
		rows.Close()
		t.Logf("durable prune plan %s:\n%s", name, strings.Join(plan, "\n"))
		if !strings.Contains(strings.Join(plan, "\n"), name) {
			t.Fatal("durable prune scan is not index-backed", name)
		}
	}
}
