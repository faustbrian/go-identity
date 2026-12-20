//go:build integration

package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/delivery"
)

func TestEmailDeliveryMetadataRetainedMembershipAndErasureVersion(t *testing.T) {
	ctx, pool := intentDatabase(t)
	if _, err := pool.Exec(ctx, attemptSchemaSQL+stateSchemaSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, emailMetadataExportIndexSQL); err != nil {
		t.Fatal("selected concurrent index", err)
	}
	s, p := preparedFixture(t, false)
	seedIntentCommand(t, ctx, pool, p)
	tx := beginIntentTestTransaction(t, ctx, pool)
	if err := persistInTestTransaction(ctx, s, []preparedIntent{p}, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`DELETE FROM identity.delivery_intents`,
		`TRUNCATE identity.delivery_intents CASCADE`,
		`UPDATE identity.delivery_intents SET subject_id='foreign'`,
		`UPDATE identity.delivery_intents SET purpose='foreign'`,
		`UPDATE identity.delivery_intents SET status_version=10`,
	} {
		if _, err := pool.Exec(ctx, query); err == nil {
			t.Fatal("retained membership or original status frontier was writable")
		}
	}
	worker, err := newAttemptStore(pool, "test", s.codec, delivery.DefaultConfig(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tenant := delivery.TenantID(p.binding.Command.TenantID)
	claim, err := worker.Claim(ctx, delivery.ClaimRequest{TenantID: tenant, WorkerID: "metadata-native-worker"})
	if err != nil || !claim.Claimed {
		t.Fatal("actual original native claim", err)
	}
	if _, err := worker.Complete(ctx, delivery.CompleteRequest{TenantID: tenant, IntentID: claim.Attempt.IntentID, Generation: 1, WorkerID: "metadata-native-worker", Invoked: true, Result: delivery.DeliveryResult{State: delivery.StateDelivered, ObservedAt: time.Now().UTC()}}); err != nil {
		t.Fatal("actual original native completion/erasure", err)
	}
	var retained bool
	if err := pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(i.status_version=3 AND i.ciphertext IS NULL AND i.payload_erased_at IS NOT NULL AND i.state='confirmed' AND h.outcome=4 AND h.completed_at IS NOT NULL)
FROM identity.delivery_intents i JOIN identity.delivery_attempt_history h USING(deployment,tenant_id,effect_id)`).Scan(&retained); err != nil || !retained {
		t.Fatal("native payload erasure shrank membership or failed to advance its frontier", err)
	}
}
