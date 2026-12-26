//go:build integration

package postgres

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// testStatusCascadeConsumers drives one committed password compromise
// cascade's consumers through lock, acknowledgement, replay and the derived
// settlement, which stays pending until every frozen consumer acknowledged.
// Consumers the compromise Work staged are already acknowledged at admission.
func testStatusCascadeConsumers(t *testing.T, ctx context.Context, pool *database.Pool, scope StatusCascadeConsumerScope, contracts map[string]StatusConsumerContract, staged []stagedCompromiseOutcome) {
	t.Helper()
	pre := map[string]StatusConsumerOutcome{}
	for _, s := range staged {
		pre[s.consumer] = s.outcome
	}
	var manifest []string
	for _, id := range identity.PasswordCompromiseConsumers() {
		if _, ok := pre[id]; !ok {
			manifest = append(manifest, id)
		}
	}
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
		frozen := identity.PasswordCompromiseConsumers()
		if err != nil || settlement.Status != identity.RevocationPending || len(settlement.Consumers) != len(frozen) || len(settlement.Limited) != 0 {
			t.Fatal("a fresh cascade must settle as pending", err, settlement.Status)
		}
		for i, c := range settlement.Consumers {
			_, staged := pre[frozen[i]]
			if c.Owner != frozen[i] || (c.Status == identity.RevocationCompleted) != staged {
				t.Fatal("only staged consumers are acknowledged at admission, in manifest order", i)
			}
		}
		for id, outcome := range pre {
			staged, err := LockStatusCascadeConsumer(ctx, tx, scope, selection(id))
			if err != nil || staged.Acknowledgement != (StatusConsumerAcknowledgement{Outcome: outcome}) || !staged.AcknowledgedAt.Equal(staged.RequestedAt) {
				t.Fatal("a staged consumer is acknowledged with the cascade's admission", id, err)
			}
		}
		admission, err := LockStatusCascadeConsumer(ctx, tx, scope, selection(manifest[0]))
		if err != nil || admission.OperationID != identity.PasswordCompromiseOperationID || admission.EventType != "password.compromised.v1" ||
			admission.EventID != lifecycleEventID(scope.CommandID, 0) || admission.AuthorityVersion <= 1 || admission.Acknowledgement != (StatusConsumerAcknowledgement{}) || !admission.AcknowledgedAt.IsZero() ||
			admission.Held || admission.HoldVersion == 0 {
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
	// The live legal hold is reported to consumers, share-locked.
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	inTx(func(tx pgx.Tx) {
		held, err := LockStatusCascadeConsumer(ctx, tx, scope, selection(manifest[0]))
		if err != nil || !held.Held || held.HoldVersion < 2 {
			t.Fatal("the live legal hold must be reported", err)
		}
	})
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	applied := StatusConsumerAcknowledgement{Outcome: StatusConsumerApplied}
	// A same acknowledgement racing a committed one replays it.
	racing, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	first, err := AcknowledgeStatusCascadeConsumer(ctx, racing, scope, selection(manifest[0]), applied)
	if err != nil || first.Acknowledgement != applied || first.AcknowledgedAt.IsZero() {
		_ = racing.Rollback(ctx)
		t.Fatal("first acknowledgement", err)
	}
	type raced struct {
		admission StatusCascadeConsumerAdmission
		err       error
	}
	second := make(chan raced, 1)
	go func() {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			second <- raced{err: err}
			return
		}
		defer func() { _ = tx.Rollback(ctx) }()
		a, err := AcknowledgeStatusCascadeConsumer(ctx, tx, scope, selection(manifest[0]), applied)
		if err == nil {
			err = tx.Commit(ctx)
		}
		second <- raced{a, err}
	}()
	if err := racing.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if r := <-second; r.err != nil || r.admission.Acknowledgement != applied || !r.admission.AcknowledgedAt.Equal(first.AcknowledgedAt) {
		t.Fatal("a concurrent same acknowledgement must replay the committed one", r.err)
	}
	inTx(func(tx pgx.Tx) {
		replay, err := AcknowledgeStatusCascadeConsumer(ctx, tx, scope, selection(manifest[0]), applied)
		if err != nil || replay.Acknowledgement != applied || !replay.AcknowledgedAt.Equal(first.AcknowledgedAt) {
			t.Fatal("a replay must return the original acknowledgement", err)
		}
		limited := StatusConsumerAcknowledgement{Outcome: StatusConsumerLimited, Limitation: identity.LifecycleLimitationExternalOperationUnsupported}
		if _, err := AcknowledgeStatusCascadeConsumer(ctx, tx, scope, selection(manifest[0]), limited); !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("a different outcome must conflict", err)
		}
	})
	inTx(func(tx pgx.Tx) {
		settlement, err := ReadStatusCascadeSettlement(ctx, tx, scope)
		status := map[string]identity.RevocationStatus{}
		for _, c := range settlement.Consumers {
			status[c.Owner] = c.Status
		}
		if err != nil || settlement.Status != identity.RevocationPending || status[manifest[0]] != identity.RevocationCompleted || status[manifest[1]] != identity.RevocationPending {
			t.Fatal("a partial acknowledgement must stay pending", err)
		}
	})
	limited := manifest[len(manifest)-2]
	inTx(func(tx pgx.Tx) {
		for _, id := range manifest[1:] {
			outcome := StatusConsumerAcknowledgement{Outcome: StatusConsumerNotApplicable}
			if id == limited {
				outcome = StatusConsumerAcknowledgement{Outcome: StatusConsumerLimited, Limitation: identity.LifecycleLimitationExternalOperationUnsupported}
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
	// The ledger is immutable: neither a rewrite nor a delete may change it.
	for _, mutation := range []string{
		`UPDATE identity.status_consumer_acknowledgements SET outcome='applied',limitation_code=NULL WHERE tenant_id=$1 AND cascade_id=$2`,
		`DELETE FROM identity.status_consumer_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2`,
	} {
		if _, err := pool.Raw().Exec(ctx, mutation, string(scope.TenantID), string(scope.CascadeID)); err == nil || !strings.Contains(err.Error(), "immutable") {
			t.Fatal("an acknowledgement must be immutable", mutation, err)
		}
	}
	var state string
	if err := pool.Raw().QueryRow(ctx, `SELECT state FROM identity.status_cascades WHERE tenant_id=$1 AND cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID)).Scan(&state); err != nil || state != "pending" {
		t.Fatal("settlement is derived; the cascade row stays pending", err, state)
	}
}
