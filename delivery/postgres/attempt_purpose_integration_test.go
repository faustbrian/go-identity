//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/delivery"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
)

func TestDurableAttemptProjectsAuthenticatedMessagePurpose(t *testing.T) {
	for _, purpose := range []delivery.MessagePurpose{delivery.MessagePurposeOTPSignin, "verification"} {
		t.Run(string(purpose), func(t *testing.T) {
			ctx, pool := intentDatabase(t)
			if _, err := pool.Exec(ctx, attemptSchemaSQL); err != nil {
				t.Fatal("worker migration failed", err)
			}
			codec, binding, payload := custodyFixture(t)
			binding.Intent.Purpose = string(purpose)
			binding.Intent.EffectID = deliveryEffectID(binding.Deployment, binding.Command, binding.Intent.EffectIndex)
			frozen, envelope, err := codec.seal(ctx, binding, payload, "envelope-a")
			if err != nil {
				t.Fatal("original purpose custody unavailable", err)
			}
			store, err := newIntentStore("test", codec, map[uint64]providerProfile{1: {name: "test-provider", policyVersion: 1}})
			if err != nil {
				t.Fatal(err)
			}
			plan := identitypostgres.DeliveryPlan{Contributor: store.Descriptor(), Intents: []identitypostgres.DeliveryIntentPlan{frozen.Intent}}
			prepared, err := store.prepare(binding.Command, plan, []identitypostgres.DeliveryEnvelope{envelope})
			if err != nil || len(prepared) != 1 {
				t.Fatal("original purpose preparation unavailable", err)
			}
			seedIntentCommand(t, ctx, pool, prepared[0])
			tx := beginIntentTestTransaction(t, ctx, pool)
			if err := persistInTestTransaction(ctx, store, prepared, tx); err != nil {
				t.Fatal(err)
			}
			if tx.Commit(ctx) != nil {
				t.Fatal("original purpose admission did not commit")
			}
			worker, err := newAttemptStore(pool, "test", codec, delivery.DefaultConfig(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			claim, err := worker.Claim(ctx, delivery.ClaimRequest{TenantID: "tenant-a", WorkerID: "purpose-worker"})
			if err != nil || !claim.Claimed || claim.Attempt.MessagePurpose != purpose {
				t.Fatal("native claim lost the immutable authenticated message purpose", err)
			}
			capture, err := delivery.NewCaptureSender(delivery.CaptureConfig{TenantID: "tenant-a", MaxAttempts: 2, MaxBytes: 8192})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = capture.Close() })
			if _, err := capture.Send(ctx, claim.Attempt); err != nil {
				t.Fatal("genuine native claim did not reach capture", err)
			}
			count, err := capture.ClearOTP(ctx)
			want := uint32(0)
			if purpose == delivery.MessagePurposeOTPSignin {
				want = 1
			}
			if err != nil || count != want {
				t.Fatal("typed native claim selected incorrect captured content", err)
			}
			if _, err := worker.Complete(ctx, delivery.CompleteRequest{TenantID: "tenant-a", IntentID: claim.Attempt.IntentID, WorkerID: "purpose-worker", Generation: claim.Attempt.Generation, Invoked: true, Result: delivery.DeliveryResult{State: delivery.StateAccepted, ObservedAt: time.Now().UTC()}}); err != nil {
				t.Fatal("native capture observation did not retain worker completion", err)
			}
			if _, err := capture.Snapshot(context.Background()); err != nil {
				t.Fatal("clearing unexpectedly closed the native capture")
			}
		})
	}
}
