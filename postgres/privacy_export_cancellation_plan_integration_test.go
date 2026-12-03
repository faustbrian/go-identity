//go:build integration

package postgres

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func verifyPrivacyExportCancellationPlans(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	assertCorpus := func(extraObjects int) {
		t.Helper()
		var objects, staging, metadata, jobs, queued, running int
		if err := conn.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE status='staging'),
 count(*) FILTER(WHERE num_nonnulls(manifest_record,manifest_digest,ciphertext_bytes,ciphertext_digest,sealed_at,
 published_at,erasure_operation_id,erasure_generation,erasure_reason,erasure_requested_at,erasure_deadline,erasure_legal_hold_version)<>0),
 (SELECT count(*) FROM identity.privacy_export_jobs),
 (SELECT count(*) FROM identity.privacy_export_jobs WHERE status='queued'),
 (SELECT count(*) FROM identity.privacy_export_jobs WHERE status='running')
 FROM identity.privacy_export_objects`).Scan(&objects, &staging, &metadata, &jobs, &queued, &running); err != nil ||
			objects != 9999+extraObjects || staging != objects || metadata != 0 || jobs != 20512 || queued != 10000 || running != 10000 {
			t.Fatal("cancellation probe changed the retained corpus", objects, staging, metadata, jobs, queued, running, err)
		}
	}
	assertCorpus(0)
	t.Log("Cancellation statements are new and have no predecessor. Reuse the parent's engine, real migration schema, analyzed 20,512-job/9,999-object corpus, reserved pgx connection and normal planner. Native Go strings carry numeric generation and legal-hold versions; queued cancellation binds an untyped nil, while running cancellation binds numeric text. One discarded warmup and three warm client and instrumented engine samples; measured writes and executed plans roll back. Generation history at the 32-generation cap is shape-only data, not authenticated cancellation or cleanup authority. No production, cold-cache, contention, whole cancellation, commit/durability, storage-I/O or churn-equilibrium claim; existing owner/job/object authentication and clock work remain outside these incremental statements.")

	type cancellationQuery struct {
		name, sql, relation string
		args                []any
		want                int
		prepare             func(*testing.T, pgx.Tx)
	}
	measure := func(t *testing.T, query cancellationQuery) {
		t.Helper()
		isRead := query.sql == lockPrivacyExportCancellationGenerationsSQL
		statement, err := conn.Prepare(ctx, "", query.sql)
		if err != nil {
			t.Fatal("describe native cancellation statement", err)
		}
		types := make([]string, len(query.args))
		for i, arg := range query.args {
			types[i] = fmt.Sprintf("%T", arg)
		}
		t.Logf("exact SQL=%s; native binding types=%v; PostgreSQL OIDs=%v; synthetic bindings=%#v", query.sql, types, statement.ParamOIDs, query.args)
		if isRead {
			readCtx, done := context.WithTimeout(ctx, 2*time.Second)
			defer done()
			probePrivacyWorkerSealStatement(t, readCtx, conn, query.sql, query.args, query.want)
		}
		for sample := 0; sample <= 3; sample++ {
			for _, explain := range []bool{false, true} {
				if isRead && !explain {
					continue // Reuse the native read helper's client samples.
				}
				func() {
					tx, err := conn.Begin(ctx)
					if err != nil {
						t.Fatal("begin bounded cancellation sample", err)
					}
					defer func() {
						cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
						defer done()
						if err := tx.Rollback(cleanup); err != nil {
							t.Error("rollback cancellation sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
						t.Fatal("bound cancellation sample", err)
					}
					if query.prepare != nil {
						query.prepare(t, tx)
					}
					if explain {
						rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query.sql, query.args...)
						if err != nil {
							t.Fatal("execute native cancellation plan", err)
						}
						lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
						plan := strings.Join(lines, "\n")
						indexed := strings.Contains(plan, "Index Scan using "+query.relation+"_pkey")
						if isRead {
							indexed = indexed || strings.Contains(plan, "Bitmap Index Scan on privacy_export_objects_pkey")
						}
						if query.relation == "privacy_export_jobs" {
							indexed = indexed || strings.Contains(plan, "Index Scan using privacy_export_jobs_export_id_key")
						}
						if !isRead && query.relation == "privacy_export_objects" {
							indexed = indexed || strings.Contains(plan, "Index Scan using privacy_export_objects_object_id_key")
						}
						if err != nil || !indexed || !strings.Contains(plan, "Index Cond:") || !strings.Contains(plan, "export_id =") || strings.Contains(plan, "Seq Scan") {
							t.Fatal("cancellation statement lost its export-bounded indexed access path", plan, err)
						}
						if isRead {
							actual := fmt.Sprintf("rows=%d loops=1", query.want)
							decimal := fmt.Sprintf("rows=%d.00 loops=1", query.want)
							if len(lines) == 0 || !strings.Contains(lines[0], actual) && !strings.Contains(lines[0], decimal) {
								t.Fatal("generation enumeration plan returned unexpected actual rows", query.want, plan)
							}
						}
						if sample != 0 {
							t.Logf("sample=%d; instrumented engine execution, actual rows, examined work and buffers:\n%s", sample, plan)
						}
						return
					}
					started := time.Now()
					tag, err := tx.Exec(ctx, query.sql, query.args...)
					elapsed := time.Since(started)
					if err != nil || tag.RowsAffected() != int64(query.want) {
						t.Fatal("cancellation affected-row mismatch", tag.RowsAffected(), query.want, err)
					}
					if sample != 0 {
						t.Logf("sample=%d; statement client elapsed=%s; affected=%d; excludes setup, verification, plan collection and rollback", sample, elapsed, tag.RowsAffected())
					}
					if query.want != 1 {
						return
					}
					if query.sql == cancelRetainedPrivacyExportJobSQL {
						var status string
						var generation *string
						if err := tx.QueryRow(ctx, `SELECT status,worker_generation::text FROM identity.privacy_export_jobs WHERE export_id=$1`, query.args[0]).Scan(&status, &generation); err != nil || status != "cancelled" ||
							query.args[4] == nil && generation != nil || query.args[4] != nil && (generation == nil || *generation != query.args[4]) {
							t.Fatal("job cancellation changed retained worker identity or missed its target", status, generation, err)
						}
						return
					}
					var status, operation, generation, reason, holdVersion string
					var requested, deadline time.Time
					if err := tx.QueryRow(ctx, `SELECT status,erasure_operation_id,erasure_generation::text,erasure_reason,
 erasure_requested_at,erasure_deadline,erasure_legal_hold_version::text FROM identity.privacy_export_objects
 WHERE export_id=$1 AND worker_generation=$2::numeric`, query.args[:2]...).Scan(&status, &operation, &generation, &reason, &requested, &deadline, &holdVersion); err != nil ||
						status != query.args[5] || operation != query.args[6] || generation != "1" || reason != query.args[7] ||
						!requested.Equal(query.args[8].(time.Time)) || !deadline.Equal(query.args[9].(time.Time)) || holdVersion != query.args[10] {
						t.Fatal("cancellation scheduling did not retain exact cleanup metadata", status, operation, generation, reason, requested, deadline, holdVersion, err)
					}
				}()
			}
		}
	}

	changed := func(args []any, index int, value any) []any {
		copy := append([]any(nil), args...)
		copy[index] = value
		return copy
	}
	now := time.Date(2099, 1, 1, 0, 2, 0, 0, time.UTC)
	for _, target := range []struct {
		name, queuedTenant, runningTenant string
		queued, running                   int
	}{
		{"hot", "tenant-hot", "tenant-hot", 1, 4},
		{"sparse", "tenant-1", "tenant-2", 16001, 16002},
	} {
		t.Run("cancellation-"+target.name, func(t *testing.T) {
			exportID := func(number int) string {
				text := strconv.Itoa(number)
				return strings.Repeat("A", 22-len(text)) + text
			}
			runningExport, runningUser := exportID(target.running), fmt.Sprintf("user-%d", target.running)
			readArgs := []any{runningExport, target.runningTenant, runningUser, privacyExportCancellationGenerationLimit + 1}
			scheduleArgs := []any{runningExport, "1", target.runningTenant, runningUser, "staging", "erasure-pending",
				"AgICAgICAgICAgICAgICAg", "job-terminated", now, now.Add(24 * time.Hour), "1"}
			heldArgs := changed(changed(scheduleArgs, 5, "retained-encrypted-under-hold"), 7, "legal-hold")
			queuedArgs := []any{exportID(target.queued), target.queuedTenant, fmt.Sprintf("user-%d", target.queued), "queued", nil}
			runningArgs := []any{runningExport, target.runningTenant, runningUser, "running", "1"}
			prepareSealed := func(t *testing.T, tx pgx.Tx) {
				t.Helper()
				tag, err := tx.Exec(ctx, `UPDATE identity.privacy_export_objects SET status='sealed',manifest_record=$2,
 manifest_digest=$3,ciphertext_bytes=1024,ciphertext_digest=$3,sealed_at=created_at
 WHERE export_id=$1 AND worker_generation=1 AND status='staging'`, runningExport, []byte(`{}`), make([]byte, 32))
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("prepare shape-only sealed cancellation object", tag.RowsAffected(), err)
				}
			}
			preparePublished := func(t *testing.T, tx pgx.Tx) {
				t.Helper()
				prepareSealed(t, tx)
				if tag, err := tx.Exec(ctx, `UPDATE identity.privacy_export_objects SET status='published',published_at=sealed_at
 WHERE export_id=$1 AND worker_generation=1 AND status='sealed'`, runningExport); err != nil || tag.RowsAffected() != 1 {
					t.Fatal("prepare shape-only published cancellation object", tag.RowsAffected(), err)
				}
			}
			for _, query := range []cancellationQuery{
				{"generations", lockPrivacyExportCancellationGenerationsSQL, "privacy_export_objects", readArgs, 1, nil},
				{"generations-missing", lockPrivacyExportCancellationGenerationsSQL, "privacy_export_objects", changed(readArgs, 0, strings.Repeat("Z", 22)), 0, nil},
				{"generations-wrong-tenant", lockPrivacyExportCancellationGenerationsSQL, "privacy_export_objects", changed(readArgs, 1, "tenant-absent"), 0, nil},
				{"generations-wrong-subject", lockPrivacyExportCancellationGenerationsSQL, "privacy_export_objects", changed(readArgs, 2, "user-absent"), 0, nil},
				{"schedule-staging", schedulePrivacyExportCancellationObjectSQL, "privacy_export_objects", scheduleArgs, 1, nil},
				{"schedule-sealed", schedulePrivacyExportCancellationObjectSQL, "privacy_export_objects", changed(scheduleArgs, 4, "sealed"), 1, prepareSealed},
				{"schedule-published", schedulePrivacyExportCancellationObjectSQL, "privacy_export_objects", changed(scheduleArgs, 4, "published"), 1, preparePublished},
				{"schedule-held", schedulePrivacyExportCancellationObjectSQL, "privacy_export_objects", heldArgs, 1, nil},
				{"schedule-missing", schedulePrivacyExportCancellationObjectSQL, "privacy_export_objects", changed(scheduleArgs, 0, strings.Repeat("Z", 22)), 0, nil},
				{"schedule-wrong-generation", schedulePrivacyExportCancellationObjectSQL, "privacy_export_objects", changed(scheduleArgs, 1, "2"), 0, nil},
				{"schedule-wrong-tenant", schedulePrivacyExportCancellationObjectSQL, "privacy_export_objects", changed(scheduleArgs, 2, "tenant-absent"), 0, nil},
				{"schedule-wrong-subject", schedulePrivacyExportCancellationObjectSQL, "privacy_export_objects", changed(scheduleArgs, 3, "user-absent"), 0, nil},
				{"schedule-stale-state", schedulePrivacyExportCancellationObjectSQL, "privacy_export_objects", changed(scheduleArgs, 4, "published"), 0, nil},
				{"cancel-queued-nil-generation", cancelRetainedPrivacyExportJobSQL, "privacy_export_jobs", queuedArgs, 1, nil},
				{"cancel-running-numeric-text", cancelRetainedPrivacyExportJobSQL, "privacy_export_jobs", runningArgs, 1, nil},
				{"cancel-missing", cancelRetainedPrivacyExportJobSQL, "privacy_export_jobs", changed(runningArgs, 0, strings.Repeat("Z", 22)), 0, nil},
				{"cancel-wrong-tenant", cancelRetainedPrivacyExportJobSQL, "privacy_export_jobs", changed(runningArgs, 1, "tenant-absent"), 0, nil},
				{"cancel-wrong-subject", cancelRetainedPrivacyExportJobSQL, "privacy_export_jobs", changed(runningArgs, 2, "user-absent"), 0, nil},
				{"cancel-stale-status", cancelRetainedPrivacyExportJobSQL, "privacy_export_jobs", changed(runningArgs, 3, "queued"), 0, nil},
				{"cancel-stale-generation", cancelRetainedPrivacyExportJobSQL, "privacy_export_jobs", changed(runningArgs, 4, "2"), 0, nil},
				{"cancel-running-nil-generation", cancelRetainedPrivacyExportJobSQL, "privacy_export_jobs", changed(runningArgs, 4, nil), 0, nil},
				{"cancel-queued-numeric-generation", cancelRetainedPrivacyExportJobSQL, "privacy_export_jobs", changed(queuedArgs, 4, "1"), 0, nil},
			} {
				t.Run(query.name, func(t *testing.T) { measure(t, query) })
			}
		})
	}
	assertCorpus(0)

	// Retain the conn-based native timing helper by restoring this isolated
	// fixture explicitly; generated object IDs cannot overlap the seed IDs.
	seeded, restored := false, false
	restore := func() {
		t.Helper()
		if !seeded || restored {
			return
		}
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		tag, err := conn.Exec(cleanup, `DELETE FROM identity.privacy_export_objects WHERE
 ((tenant_id='tenant-hot' AND user_id='user-4' AND export_id=$1)
 OR (tenant_id='tenant-2' AND user_id='user-16002' AND export_id=$2))
 AND worker_generation BETWEEN 2 AND $3::numeric`, strings.Repeat("A", 21)+"4", strings.Repeat("A", 17)+"16002", strconv.Itoa(privacyExportCancellationGenerationLimit))
		if err != nil || tag.RowsAffected() != int64(2*(privacyExportCancellationGenerationLimit-1)) {
			t.Error("restore scoped cancellation generation history", tag.RowsAffected(), err)
			return
		}
		restored = true
		if _, err := conn.Exec(cleanup, `ANALYZE identity.privacy_export_objects`); err != nil {
			t.Error("restore cancellation corpus statistics", err)
		}
	}
	defer restore()
	seedCtx, done := context.WithTimeout(ctx, 5*time.Second)
	tag, err := conn.Exec(seedCtx, `INSERT INTO identity.privacy_export_objects
 (tenant_id,user_id,export_id,worker_generation,object_id,object_ref_digest,snapshot_digest,privacy_epoch,claim_id,created_at,status)
 SELECT o.tenant_id,o.user_id,o.export_id,g::numeric,
 translate(rtrim(encode(decode(lpad(to_hex(substring(o.user_id FROM 6)::integer*64+g+20000),32,'0'),'hex'),'base64'),'='),'+/','-_'),
 o.object_ref_digest,o.snapshot_digest,o.privacy_epoch,o.claim_id,o.created_at,'staging'
 FROM identity.privacy_export_objects o CROSS JOIN generate_series(2,$1::integer) g
 WHERE o.worker_generation=1 AND ((o.tenant_id='tenant-hot' AND o.user_id='user-4')
 OR (o.tenant_id='tenant-2' AND o.user_id='user-16002'))`, privacyExportCancellationGenerationLimit)
	done()
	if err != nil {
		t.Fatal("seed shape-only cancellation generation history", err)
	}
	seeded = true
	if tag.RowsAffected() != int64(2*(privacyExportCancellationGenerationLimit-1)) {
		t.Fatal("cancellation history seed missed its cap", tag.RowsAffected())
	}
	analyzeCtx, done := context.WithTimeout(ctx, 5*time.Second)
	_, err = conn.Exec(analyzeCtx, `ANALYZE identity.privacy_export_objects`)
	done()
	if err != nil {
		t.Fatal("analyze cancellation generation history", err)
	}
	assertCorpus(2 * (privacyExportCancellationGenerationLimit - 1))
	t.Logf("dense cancellation fixture: objects=%d; hot and sparse selected exports each retain generations 1..%d; parent jobs remain unchanged", 9999+2*(privacyExportCancellationGenerationLimit-1), privacyExportCancellationGenerationLimit)
	for _, target := range []struct{ name, export, tenant, user string }{
		{"hot", strings.Repeat("A", 21) + "4", "tenant-hot", "user-4"},
		{"sparse", strings.Repeat("A", 17) + "16002", "tenant-2", "user-16002"},
	} {
		t.Run("cancellation-generations-at-cap-"+target.name, func(t *testing.T) {
			args := []any{target.export, target.tenant, target.user, privacyExportCancellationGenerationLimit + 1}
			measure(t, cancellationQuery{"generations-at-cap", lockPrivacyExportCancellationGenerationsSQL, "privacy_export_objects", args, privacyExportCancellationGenerationLimit, nil})
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal("begin numeric generation iteration check", err)
			}
			defer func() {
				cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
				defer done()
				if err := tx.Rollback(cleanup); err != nil {
					t.Error("rollback numeric generation iteration check", err)
				}
			}()
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal("bound numeric generation iteration check", err)
			}
			rows, err := tx.Query(ctx, lockPrivacyExportCancellationGenerationsSQL, args...)
			if err != nil {
				t.Fatal("read native numeric generation order", err)
			}
			generations, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || len(generations) != privacyExportCancellationGenerationLimit {
				t.Fatal("numeric generation history did not reach cap", generations, err)
			}
			for i, generation := range generations {
				if generation != strconv.Itoa(i+1) {
					t.Fatal("generation iteration is not numeric; generation 10 must follow 9", generations)
				}
			}
			t.Logf("native string projection in numeric iteration order=%v; limit binding=%#v (%T)", generations, args[3], args[3])
		})
	}
	restore()
	assertCorpus(0)
}
