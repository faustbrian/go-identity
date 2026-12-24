//go:build integration

package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// testStatusCascadeConsumers drives one committed password compromise
// cascade's consumers through lock, acknowledgement, replay and the derived
// settlement, which stays pending until every frozen consumer acknowledged.
func testStatusCascadeConsumers(t *testing.T, ctx context.Context, pool *database.Pool, scope StatusCascadeConsumerScope, contracts map[string]StatusConsumerContract) {
	t.Helper()
	manifest := identity.PasswordCompromiseConsumers()
	selection := func(id string) StatusCascadeConsumerSelection {
		return StatusCascadeConsumerSelection{ID: id, Contract: contracts[id]}
	}
	inTx := func(f func(pgx.Tx)) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		f(tx)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	inTx(func(tx pgx.Tx) {
		settlement, err := ReadStatusCascadeSettlement(ctx, tx, scope)
		if err != nil || settlement.Status != identity.RevocationPending || len(settlement.Consumers) != len(manifest) || len(settlement.Limited) != 0 {
			t.Fatal("a fresh cascade must settle as pending", err, settlement.Status)
		}
		for i, c := range settlement.Consumers {
			if c.Owner != manifest[i] || c.Status != identity.RevocationPending {
				t.Fatal("every frozen consumer starts pending in manifest order", i)
			}
		}
		admission, err := LockStatusCascadeConsumer(ctx, tx, scope, selection(manifest[0]))
		if err != nil || admission.OperationID != identity.PasswordCompromiseOperationID || admission.EventType != "password.compromised.v1" ||
			admission.EventID != lifecycleEventID(scope.CommandID, 0) || admission.AuthorityVersion <= 1 || admission.Outcome != "" || !admission.AcknowledgedAt.IsZero() {
			t.Fatal("the original committed trigger must admit", err)
		}
	})
	inTx(func(tx pgx.Tx) {
		wrong := selection(manifest[0])
		wrong.Contract.Fingerprint[31] ^= 1
		if _, err := LockStatusCascadeConsumer(ctx, tx, scope, wrong); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("a contract other than the frozen one must conflict", err)
		}
	})
	inTx(func(tx pgx.Tx) {
		other, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		foreign := scope
		foreign.CommandID = other
		if _, err := LockStatusCascadeConsumer(ctx, tx, foreign, selection(manifest[0])); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("another command must not admit the cascade", err)
		}
		if _, err := ReadStatusCascadeSettlement(ctx, tx, foreign); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("another command has no settlement", err)
		}
	})
	var first StatusCascadeConsumerAdmission
	inTx(func(tx pgx.Tx) {
		var err error
		if first, err = AcknowledgeStatusCascadeConsumer(ctx, tx, scope, selection(manifest[0]), StatusConsumerApplied); err != nil || first.Outcome != StatusConsumerApplied || first.AcknowledgedAt.IsZero() {
			t.Fatal("first acknowledgement", err)
		}
	})
	inTx(func(tx pgx.Tx) {
		replay, err := AcknowledgeStatusCascadeConsumer(ctx, tx, scope, selection(manifest[0]), StatusConsumerApplied)
		if err != nil || replay.Outcome != StatusConsumerApplied || !replay.AcknowledgedAt.Equal(first.AcknowledgedAt) {
			t.Fatal("a replay must return the original acknowledgement", err)
		}
		if _, err := AcknowledgeStatusCascadeConsumer(ctx, tx, scope, selection(manifest[0]), StatusConsumerLimited); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("a different outcome must conflict", err)
		}
	})
	inTx(func(tx pgx.Tx) {
		settlement, err := ReadStatusCascadeSettlement(ctx, tx, scope)
		if err != nil || settlement.Status != identity.RevocationPending || settlement.Consumers[0].Status != identity.RevocationCompleted || settlement.Consumers[1].Status != identity.RevocationPending {
			t.Fatal("a partial acknowledgement must stay pending", err)
		}
	})
	limited := manifest[len(manifest)-2]
	inTx(func(tx pgx.Tx) {
		for _, id := range manifest[1:] {
			outcome := StatusConsumerNotApplicable
			if id == limited {
				outcome = StatusConsumerLimited
			}
			if _, err := AcknowledgeStatusCascadeConsumer(ctx, tx, scope, selection(id), outcome); err != nil {
				t.Fatal("acknowledge", id, err)
			}
		}
		settlement, err := ReadStatusCascadeSettlement(ctx, tx, scope)
		if err != nil || settlement.Status != identity.RevocationCompleted || !slices.Equal(settlement.Limited, []string{limited}) {
			t.Fatal("every acknowledged consumer settles completed and reports limited ones", err, settlement.Limited)
		}
	})
	var state string
	if err := pool.Raw().QueryRow(ctx, `SELECT state FROM identity.status_cascades WHERE tenant_id=$1 AND cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID)).Scan(&state); err != nil || state != "pending" {
		t.Fatal("settlement is derived; the cascade row stays pending", err, state)
	}
}
