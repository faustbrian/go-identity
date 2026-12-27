//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// The delivery acknowledgement is recorded only once no payload attributable
// to the user holds ciphertext: queued payloads are erased first, and
// submitted or unknown ones keep the consumer pending until they are due and
// the expired eraser removes them. Foreign payloads never block it.
func TestUserAnonymizeDeliveryCompletionWaitsForEveryAttributablePayload(t *testing.T) {
	ctx, pool, owned, custody, binding, _ := anonymizePayloadFixture(t)
	for _, sql := range []string{receiptSchemaSQL, reconciliationSchemaSQL, reconciliationCommandSchemaSQL, reconciliationQuerySchemaSQL} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal("install retained provider outcome and cursor custody", err)
		}
	}
	payloadConfig := UserAnonymizePayloadConfig{
		MaximumDuration:        2 * time.Second,
		ConsumerContract:       kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{17}},
		RetentionPolicyVersion: 1, AuditActorID: "worker-service",
		AuditCorrelationID: "privacy-completion", AuditPolicyID: "privacy-policy", AuditPolicyVersion: 1,
	}
	scope := admitPayloadAnonymization(t, ctx, pool, binding, payloadConfig)
	queued, err := (UserAnonymizePayloadMigrationSource{Version: 504, IndexVersion: 505}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := (UserAnonymizeExpiredPayloadMigrationSource{Version: 506}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	completionHistory, err := (UserAnonymizeDeliveryCompletionMigrationSource{Version: 507}).Load(ctx)
	if err != nil || len(completionHistory) != 1 {
		t.Fatal("completion history", err)
	}
	for _, migration := range append(append(queued, expired...), completionHistory...) {
		if _, err := pool.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install delivery erasure and completion storage", migration.Name(), err)
		}
	}
	cleaner, err := NewUserAnonymizePayloadCleaner(owned, custody, payloadConfig)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x33})
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewUserAnonymizeDeliveryCompletion(owned, custody, UserAnonymizeDeliveryCompletionConfig{
		MaximumDuration: 2 * time.Second, ConsumerContract: payloadConfig.ConsumerContract, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 3, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	pending := func(name string, held bool) {
		t.Helper()
		got, err := completion.Complete(ctx, scope)
		if err != nil || got.State != UserAnonymizeDeliveryCompletionPending || got.Held != held || got.Acknowledgement.Valid() {
			t.Fatal("completion was not pending", name, err, got.State)
		}
		if _, err := completion.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeDeliveryCompletionAbsent) {
			t.Fatal("pending completion recorded evidence", name, err)
		}
	}
	pending("held", true)
	if _, err := pool.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	pending("queued payloads remain", false)
	for range 8 {
		result, err := cleaner.EraseQueued(ctx, scope, 16)
		if err != nil {
			t.Fatal("erase queued payloads", err)
		}
		if !result.QueuedRemaining {
			break
		}
	}
	var unresolved int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1 AND state IN ('submitted','outcome-unknown') AND ciphertext IS NOT NULL`,
		anonymizePayloadCommandKey(t, binding.CommandID)).Scan(&unresolved); err != nil || unresolved == 0 {
		t.Fatal("the fixture has no submitted or unknown payload to wait for", err)
	}
	pending("submitted payloads not yet due", false)
	if _, err := pool.Exec(ctx, `UPDATE identity.delivery_intents SET expires_at=clock_timestamp()-interval '1 second' WHERE command_id=$1 AND state IN ('submitted','outcome-unknown')`,
		anonymizePayloadCommandKey(t, binding.CommandID)); err != nil {
		t.Fatal("make the target's unresolved payloads due", err)
	}
	for range 8 {
		result, err := cleaner.EraseExpiredUncertain(ctx, scope, 16)
		if err != nil {
			t.Fatal("erase due unresolved payloads", err)
		}
		if !result.DueRemaining {
			break
		}
	}
	var foreign int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE command_id<>$1 AND ciphertext IS NOT NULL`,
		anonymizePayloadCommandKey(t, binding.CommandID)).Scan(&foreign); err != nil || foreign == 0 {
		t.Fatal("the fixture has no foreign payload that must not block completion", err)
	}
	completed, err := completion.Complete(ctx, scope)
	record := completed.Acknowledgement.Record()
	if err != nil || completed.State != UserAnonymizeDeliveryCompletionApplied || record.ConsumerID != "identity/delivery" || record.CascadeID != scope.CascadeID ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 1 || record.EvidenceKeyVersion != 3 {
		t.Fatal("completion did not record the applied delivery acknowledgement", err, completed.State)
	}
	if again, err := completion.Complete(ctx, scope); err != nil || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated completion did not return the original acknowledgement", err)
	}
	if status, err := completion.Status(ctx, scope); err != nil || status.Record() != record {
		t.Fatal("status did not authenticate the original acknowledgement", err)
	}
	tx, err := owned.Raw().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if read, err := completion.ReadUserAnonymizeDeliveryCompletion(ctx, tx, scope); err != nil || read.Record() != record {
		t.Fatal("the trusted same-primary read did not return the original acknowledgement", err)
	}
	other := scope
	other.Generation++
	if _, err := completion.ReadUserAnonymizeDeliveryCompletion(ctx, tx, other); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) || !errors.Is(err, ErrUserAnonymizeDeliveryCompletionAbsent) {
		t.Fatal("an absent completion is not the kernel's pending class", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE identity.delivery_user_anonymize_completions SET key_version=4`); err == nil {
		t.Fatal("the retained delivery acknowledgement was rewritable")
	}
}
