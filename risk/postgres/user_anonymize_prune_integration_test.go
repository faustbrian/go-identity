//go:build integration

package postgres

import (
	"bytes"
	"strings"
	"testing"
	"time"

	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// With a durable counter store composed, anonymization prunes it once the
// velocity window has passed: an empty store lets the consumer acknowledge,
// and a counter attempt recorded before admission holds it pending for at
// least the retry floor.
func TestUserAnonymizeWaitsForRetainedDurableCounters(t *testing.T) {
	ctx, pool := riskAnonymizeFixture(t)
	history, err := (DurableCounterMigrationSource{Schema: "risk_store", Version: 60}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prune, err := (DurableCounterPruneMigrationSource{Schema: "risk_store", ColumnVersion: 61, DefaultVersion: 62, AttemptIndex: 63, WindowIndex: 64}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range append(history, prune...) {
		riskAnonymizeExec(t, ctx, pool, m.UpSQL())
	}
	policy := protectedConfig(t).CommandCounters.Policy
	key, _ := risk.NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	durable, err := NewDurableCounterStore(DurableCounterConfig{Pool: pool, Schema: "risk_store", Namespace: "b1", Policy: policy, Keys: []risk.CounterDigestKey{key}, ReplayKey: bytes.Repeat([]byte{0x54}, 32), Tenants: []string{"tenant-a"}, MaximumRecords: 1000, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	config := riskAnonymizeConfig(t, 2*time.Second)
	config.Durable = durable
	worker, err := NewUserAnonymizeContributor(pool, config)
	if err != nil {
		t.Fatal(err)
	}

	empty := admitRiskAnonymization(t, ctx, pool, "empty-user", 9)
	releaseRiskAnonymizeHold(t, ctx, pool, "empty-user")
	afterWindow := func(scope identitypostgres.UserAnonymizeCascadeScope) UserAnonymizeResult {
		t.Helper()
		waiting, err := worker.Contribute(ctx, scope, 8)
		if err != nil || waiting.State != UserAnonymizePending || waiting.RetryAfter <= 0 || waiting.RetryAfter > 2*time.Second {
			t.Fatal("the velocity window did not keep the consumer pending", waiting.State, waiting.RetryAfter, err)
		}
		time.Sleep(waiting.RetryAfter + 50*time.Millisecond)
		result, err := worker.Contribute(ctx, scope, 8)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if none := afterWindow(empty); none.State != UserAnonymizeNotApplicable {
		t.Fatal("an empty durable store did not let the consumer acknowledge", none.State, none.RetryAfter)
	}

	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: policy, Keys: []risk.CounterDigestKey{key}, Store: durable, Clock: time.Now, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	command, err := coordinator.Prepare(risk.Context{Tenant: "tenant-a", Operation: "identity.password.signin", Attempt: "before-admission"}, risk.Subject{Network: "127.0.0.1", Device: "browser", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := durable.Mutate(ctx, command); err != nil {
		t.Fatal("the counter attempt was not recorded", err)
	}
	retained := admitRiskAnonymization(t, ctx, pool, "user-a", 8)
	releaseRiskAnonymizeHold(t, ctx, pool, "user-a")
	if held := afterWindow(retained); held.State != UserAnonymizePending || held.RetryAfter < userAnonymizeVelocityRetryFloor {
		t.Fatal("a retained durable counter attempt did not hold the consumer for the retry floor", held.State, held.RetryAfter)
	}
}

// With a velocity journal composed, anonymization prunes it once the
// velocity window has passed: an empty journal lets the consumer
// acknowledge, and an attempt recorded before admission holds it pending for
// at least the retry floor.
func TestUserAnonymizeWaitsForRetainedVelocityAttempts(t *testing.T) {
	ctx, pool := riskAnonymizeFixture(t)
	chain := VelocityActivationMigrationSource{Base: VelocityPublicationMigrationSource{Base: VelocityCoverageMigrationSource{Base: VelocityAppliedMigrationSource{Base: VelocityReplayMigrationSource{Base: VelocityIntegrityMigrationSource{Base: VelocityIntentMigrationSource{Base: VelocityMigrationSource{Base: CounterMigrationSource{Base: ReservationMigrationSource{Base: IssuanceIDMigrationSource{Base: MigrationSource{Schema: "risk_store", Version: 20}, Version: 21}, Version: 22}, Version: 23}, Version: 24}, Version: 25}, Version: 26}, Version: 27}, Version: 28}, Version: 29}, Version: 30}, Version: 31}
	history, err := chain.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prune, err := (VelocityPruneMigrationSource{Schema: "risk_store", Version: 70}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range append(history, prune...) {
		if m.Version() > 20 {
			riskAnonymizeExec(t, ctx, pool, m.UpSQL())
		}
	}
	counters := protectedConfig(t).CommandCounters
	journalConfig := VelocityJournalConfig{Pool: pool, Schema: "risk_store", Namespace: "reference/test", JournalKey: wrappingKey(5), Policy: counters.Policy, Keys: counters.Keys, Timeout: time.Second}
	journal, err := NewVelocityJournal(journalConfig)
	if err != nil {
		t.Fatal(err)
	}
	config := riskAnonymizeConfig(t, 2*time.Second)
	config.Velocity = journal
	worker, err := NewUserAnonymizeContributor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	afterWindow := func(scope identitypostgres.UserAnonymizeCascadeScope) UserAnonymizeResult {
		t.Helper()
		waiting, err := worker.Contribute(ctx, scope, 8)
		if err != nil || waiting.State != UserAnonymizePending || waiting.RetryAfter <= 0 || waiting.RetryAfter > 2*time.Second {
			t.Fatal("the velocity window did not keep the consumer pending", waiting.State, waiting.RetryAfter, err)
		}
		time.Sleep(waiting.RetryAfter + 50*time.Millisecond)
		result, err := worker.Contribute(ctx, scope, 8)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	empty := admitRiskAnonymization(t, ctx, pool, "empty-user", 9)
	releaseRiskAnonymizeHold(t, ctx, pool, "empty-user")
	if none := afterWindow(empty); none.State != UserAnonymizeNotApplicable {
		t.Fatal("an empty velocity journal did not let the consumer acknowledge", none.State, none.RetryAfter)
	}
	var preparedAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&preparedAt); err != nil {
		t.Fatal(err)
	}
	coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: counters.Policy, Keys: counters.Keys, Store: neverVelocityStore{}, Clock: func() time.Time { return preparedAt }, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	command, err := coordinator.Prepare(risk.Context{Tenant: "tenant-a", Operation: "identity.password.signin", Attempt: "before-admission"}, risk.Subject{Network: "127.0.0.1", Device: "browser", IdentifierDigest: strings.Repeat("a", 64)}, risk.BeforeCredential)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := journal.RecordAttempt(ctx, command); err != nil {
		t.Fatal("the velocity attempt was not recorded", err)
	}
	retained := admitRiskAnonymization(t, ctx, pool, "user-a", 8)
	releaseRiskAnonymizeHold(t, ctx, pool, "user-a")
	if held := afterWindow(retained); held.State != UserAnonymizePending || held.RetryAfter < userAnonymizeVelocityRetryFloor {
		t.Fatal("a retained velocity attempt did not hold the consumer for the retry floor", held.State, held.RetryAfter)
	}
}
