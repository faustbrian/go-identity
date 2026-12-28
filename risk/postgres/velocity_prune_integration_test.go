//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// testVelocityPrune proves the bounded journal prune: it removes only resolved
// attempts past VelocityPruneAge, never waits on live writers, seals the
// pruned_through watermark so recovery closure and resume accept a pruned
// applied head, while a head deleted outside the prune still blocks closure;
// and a stale retry of pruned history is refused.
func testVelocityPrune(t *testing.T, ctx context.Context, journal VelocityJournal, cfg VelocityJournalConfig) {
	t.Helper()
	steps, err := (VelocityPruneMigrationSource{Schema: "risk_store", Version: 1}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Pool.Raw().Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("prune watermark history", err)
	}
	var now time.Time
	if err := cfg.Pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	coordinator := func(at time.Time) risk.CounterCoordinator {
		c, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: cfg.Policy, Keys: cfg.Keys, Store: neverVelocityStore{}, Clock: func() time.Time { return at }, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	prepare := func(at time.Time, tenant, attempt string) risk.CounterCommand {
		command, err := coordinator(at).Prepare(risk.Context{Tenant: tenant, Operation: "identity.profile.get", Attempt: attempt}, risk.Subject{User: "prune-subject"}, risk.BeforeReturn)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	issuer, _, native, verifier := risk.NewVelocityRecoveryAuthorities()
	recovery, err := NewVelocityRecovery(VelocityRecoveryConfig{Journal: journal, MaximumWindow: time.Hour, LeaseDuration: 5 * time.Second, JournalIssuer: issuer, NativeVerifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	// applyOne records one resolved attempt, replays and applies it under a
	// new recovery epoch, and proves the epoch closes.
	applyOne := func(tenant string, epoch byte) VelocityRecoveryLease {
		t.Helper()
		receipt, err := journal.RecordAttempt(ctx, prepare(now, tenant, "applied-head"))
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.RecordResult(ctx, receipt, risk.CounterNotCommitted, nil); err != nil {
			t.Fatal(err)
		}
		lease, err := recovery.Acquire(ctx, tenant, [16]byte{epoch})
		if err != nil {
			t.Fatal(err)
		}
		page, err := recovery.ReadPage(ctx, lease, VelocityReplayCursor{}, 100)
		if err != nil || len(page.Records()) != 1 {
			t.Fatal("prune history missing", err)
		}
		owned, err := recovery.OwnedLease(ctx, lease)
		if err != nil {
			t.Fatal(err)
		}
		history, err := recovery.OwnedHistory(ctx, lease, owned, page.Records()[0])
		if err != nil {
			t.Fatal(err)
		}
		ack, err := native.Acknowledge(ctx, owned, history)
		if err != nil {
			t.Fatal(err)
		}
		if err := recovery.RecordApplied(ctx, lease, owned, ack); err != nil {
			t.Fatal(err)
		}
		if _, err := recovery.PrepareClosure(ctx, lease); err != nil {
			t.Fatal("applied history did not close", err)
		}
		return lease
	}
	age := func(tenant string) {
		t.Helper()
		if _, err := cfg.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_attempts SET prepared_at=prepared_at-interval '3 hours',recorded_at=recorded_at-interval '3 hours' WHERE tenant_id=$1`, tenant); err != nil {
			t.Fatal(err)
		}
	}

	// Without the retirement audit history an unresolved attempt is never
	// retired unrecorded: the prune fails and keeps it.
	if len(steps) != 2 {
		t.Fatal("the prune history lacks its retirement audit step", len(steps))
	}
	if _, err := journal.RecordAttempt(ctx, prepare(now, "unaudited-tenant", "abandoned")); err != nil {
		t.Fatal(err)
	}
	age("unaudited-tenant")
	if retired, err := journal.Prune(ctx, "unaudited-tenant", 8); err == nil {
		t.Fatal("an unresolved attempt was retired without an audit record", retired)
	}
	if _, retained, err := journal.RetainedThrough(ctx, "unaudited-tenant", now); err != nil || !retained {
		t.Fatal("a failed prune dropped the unresolved attempt", err)
	}
	if _, err := cfg.Pool.Raw().Exec(ctx, steps[1].UpSQL()); err != nil {
		t.Fatal("retirement audit history", err)
	}
	if retired, err := journal.Prune(ctx, "unaudited-tenant", 8); err != nil || retired.Pruned != 1 {
		t.Fatal("the audited prune did not retire the unresolved attempt", retired, err)
	}
	retirements := func(tenant string) []string {
		t.Helper()
		rows, err := cfg.Pool.Raw().Query(ctx, `SELECT outcome||':'||operation||':'||(retired_at>recorded_at)::text FROM risk_store.velocity_retirements WHERE tenant_id=$1 AND namespace_digest=$2 ORDER BY sequence`, tenant, journal.state.namespace)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
		return out
	}
	if got := retirements("unaudited-tenant"); len(got) != 1 || got[0] != "pending:identity.profile.get:true" {
		t.Fatal("the retirement was not audited", got)
	}
	// An unknown outcome is unresolved too: retiring it is audited as unknown.
	ambiguous, err := journal.RecordAttempt(ctx, prepare(now, "unknown-tenant", "ambiguous"))
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.RecordResult(ctx, ambiguous, risk.CounterUnknown, nil); err != nil {
		t.Fatal(err)
	}
	age("unknown-tenant")
	if retired, err := journal.Prune(ctx, "unknown-tenant", 8); err != nil || retired.Pruned != 1 {
		t.Fatal("the unknown attempt was not retired", retired, err)
	}
	if got := retirements("unknown-tenant"); len(got) != 1 || got[0] != "unknown:identity.profile.get:true" {
		t.Fatal("the unknown retirement was not audited as unknown", got)
	}

	// A pruned applied head closes through the sealed watermark.
	pruned := applyOne("prune-tenant", 91)
	age("prune-tenant")
	result, err := journal.Prune(ctx, "prune-tenant", 8)
	if err != nil || result.Pruned != 1 || result.Remaining {
		t.Fatal("expired resolved history not pruned", result, err)
	}
	var left int
	if err := cfg.Pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM risk_store.velocity_attempts WHERE tenant_id='prune-tenant')+
 (SELECT count(*) FROM risk_store.velocity_targets t WHERE NOT EXISTS(SELECT 1 FROM risk_store.velocity_attempts a WHERE a.sequence=t.sequence))+
 (SELECT count(*) FROM risk_store.velocity_aliases x WHERE NOT EXISTS(SELECT 1 FROM risk_store.velocity_attempts a WHERE a.sequence=x.sequence))`).Scan(&left); err != nil || left != 0 {
		t.Fatal("prune left journal rows or orphans", left, err)
	}
	if _, err := recovery.PrepareClosure(ctx, pruned); err != nil {
		t.Fatal("a pruned applied head blocked closure", err)
	}
	if _, err := recovery.ResumeApplied(ctx, pruned); err != nil {
		t.Fatal("a pruned applied head blocked resume", err)
	}
	// A tampered watermark proves nothing.
	if _, err := cfg.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_prune_watermarks SET seal=set_byte(seal,0,get_byte(seal,0)#1) WHERE tenant_id='prune-tenant'`); err != nil {
		t.Fatal(err)
	}
	var unavailable identity.UnavailableError
	if _, err := recovery.PrepareClosure(ctx, pruned); !errors.As(err, &unavailable) {
		t.Fatal("a tampered watermark granted closure", err)
	}
	if _, err := cfg.Pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_prune_watermarks SET seal=set_byte(seal,0,get_byte(seal,0)#1) WHERE tenant_id='prune-tenant'`); err != nil {
		t.Fatal(err)
	}

	// A head deleted outside the prune still blocks closure.
	lost := applyOne("lost-tenant", 92)
	for _, table := range []string{"velocity_aliases", "velocity_snapshots", "velocity_targets", "velocity_attempts"} {
		if _, err := cfg.Pool.Raw().Exec(ctx, `DELETE FROM risk_store.`+table+` WHERE sequence IN(SELECT sequence FROM risk_store.velocity_attempts WHERE tenant_id='lost-tenant')`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := recovery.PrepareClosure(ctx, lost); !errors.As(err, &unavailable) {
		t.Fatal("a head lost outside the prune granted closure", err)
	}

	// The prune retires abandoned pending history past its age and never
	// waits on a live writer holding the shared scope lock and a row lock.
	pending, err := journal.RecordAttempt(ctx, prepare(now, "busy-tenant", "pending"))
	if err != nil {
		t.Fatal(err)
	}
	_ = pending // abandoned: never resolved
	resolved, err := journal.RecordAttempt(ctx, prepare(now, "busy-tenant", "resolved"))
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.RecordResult(ctx, resolved, risk.CounterNotCommitted, nil); err != nil {
		t.Fatal(err)
	}
	locked, err := journal.RecordAttempt(ctx, prepare(now, "busy-tenant", "locked"))
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.RecordResult(ctx, locked, risk.CounterNotCommitted, nil); err != nil {
		t.Fatal(err)
	}
	age("busy-tenant")
	writer, err := cfg.Pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(context.Background()) }()
	if err := journal.state.scopeLock(ctx, writer, "busy-tenant", true); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(ctx, `SELECT 1 FROM risk_store.velocity_attempts WHERE tenant_id='busy-tenant' AND sequence=$1 FOR UPDATE`, locked.state.sequence); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	busy, err := journal.Prune(bounded, "busy-tenant", 8)
	cancel()
	if err != nil || busy.Pruned != 2 {
		t.Fatal("prune waited on a live writer, pruned a locked row or kept abandoned history", busy, err)
	}
	if err := writer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	oldest, retained, err := journal.RetainedThrough(ctx, "busy-tenant", now)
	if err != nil || !retained || oldest.After(now) {
		t.Fatal("the locked attempt was not reported as retained", err)
	}
	if again, err := journal.Prune(ctx, "busy-tenant", 8); err != nil || again.Pruned != 1 {
		t.Fatal("the released attempt was not pruned", again, err)
	}
	if _, retained, err := journal.RetainedThrough(ctx, "busy-tenant", now); err != nil || retained {
		t.Fatal("retained history remains after the prune", err)
	}
	if got := retirements("busy-tenant"); len(got) != 1 || got[0] != "pending:identity.profile.get:true" {
		t.Fatal("only the abandoned attempt's retirement is audited, not resolved ones", got)
	}
	if got := retirements("prune-tenant"); len(got) != 0 {
		t.Fatal("a resolved attempt's prune was audited as a retirement", got)
	}

	// An abandoned pending attempt blocks recovery closure until the prune
	// retires it past VelocityPruneAge, after which no retry can resolve it.
	if _, err := journal.RecordAttempt(ctx, prepare(now, "stuck-tenant", "abandoned")); err != nil {
		t.Fatal(err)
	}
	stuck, err := recovery.Acquire(ctx, "stuck-tenant", [16]byte{94})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recovery.PrepareClosure(ctx, stuck); err == nil {
		t.Fatal("an abandoned pending attempt granted closure")
	}
	age("stuck-tenant")
	if retired, err := journal.Prune(ctx, "stuck-tenant", 8); err != nil || retired.Pruned != 1 {
		t.Fatal("the abandoned attempt was not retired", retired, err)
	}
	if _, err := recovery.PrepareClosure(ctx, stuck); err != nil {
		t.Fatal("retiring the abandoned attempt did not unblock closure", err)
	}

	// The candidate scan is index-backed.
	tx, err := cfg.Pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(ctx, `EXPLAIN SELECT sequence,replay_position FROM risk_store.velocity_attempts
 WHERE tenant_id=$1 AND namespace_digest=$2 AND recorded_at<=$3
 AND replay_position IS NOT NULL AND outcome IN('committed','not_committed') ORDER BY recorded_at,sequence LIMIT 9 FOR UPDATE SKIP LOCKED`, "busy-tenant", journal.state.namespace, now.Add(-VelocityPruneAge))
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, line)
	}
	rows.Close()
	_ = tx.Rollback(ctx)
	t.Logf("velocity prune candidate plan:\n%s", strings.Join(plan, "\n"))
	if text := strings.Join(plan, "\n"); !strings.Contains(text, "risk_velocity_replay") || !strings.Contains(text, "recorded_at <=") || strings.Contains(text, "Sort") {
		t.Fatal("prune candidates are not read through the replay index")
	}

	// A stale retry of possibly pruned history fails closed.
	var expired VelocityAttemptExpiredError
	if attempt, err := journal.RecordAttempt(ctx, prepare(now.Add(-2*time.Hour), "stale-tenant", "stale")); !errors.As(err, &expired) || !errors.Is(err, risk.ErrInvalidCounterCommand) || attempt != (VelocityAttempt{}) {
		t.Fatal("a stale retry was journaled afresh", err)
	}
	if _, err := journal.Prune(ctx, "Bad Tenant", 8); err == nil {
		t.Fatal("prune accepted an invalid tenant")
	}
}
