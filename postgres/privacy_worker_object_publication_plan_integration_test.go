//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func verifyPrivacyWorkerPublicationPlans(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	var columns string
	if err := conn.QueryRow(ctx, `SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND
 ((table_name='privacy_export_objects' AND column_name IN ('export_id','worker_generation','tenant_id','user_id','object_id',
 'status','published_at','erasure_operation_id','erasure_generation','erasure_reason','erasure_requested_at','erasure_deadline','erasure_legal_hold_version'))
 OR (table_name='users' AND column_name IN ('tenant_id','user_id','legal_hold','legal_hold_version'))
 OR (table_name='privacy_export_jobs' AND column_name IN ('export_id','tenant_id','user_id','status','worker_generation')))`).Scan(&columns); err != nil {
		t.Fatal("inspect publication predicate and new column types", err)
	}
	var now time.Time
	if err := conn.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("read publication fixture clock", err)
	}
	var objectBytes [16]byte
	objectBytes[15] = 4
	objectID := base64.RawURLEncoding.EncodeToString(objectBytes[:])
	var sparseObjectBytes [16]byte
	sparseObjectBytes[14], sparseObjectBytes[15] = byte(16002>>8), byte(16002&255)
	sparseObjectID := base64.RawURLEncoding.EncodeToString(sparseObjectBytes[:])
	hotExport := strings.Repeat("A", 21) + "4"
	sparseExport := strings.Repeat("A", 17) + "16002"
	missingExport := strings.Repeat("Z", 22)
	hotObject := []any{hotExport, "1", "tenant-hot", "user-4"}
	sparseObject := []any{sparseExport, "1", "tenant-2", "user-16002"}
	missingObject := []any{missingExport, "1", "tenant-hot", "user-4"}
	wrongTenantObject := []any{hotExport, "1", "tenant-absent", "user-4"}
	wrongGenerationObject := []any{hotExport, "2", "tenant-hot", "user-4"}

	// This is only a shape-valid query fixture, not a seal or publication grant.
	tag, err := conn.Exec(ctx, `UPDATE identity.privacy_export_objects SET status='sealed',manifest_record=$5,
 manifest_digest=$6,ciphertext_bytes=1024,ciphertext_digest=$6,sealed_at=created_at
 WHERE export_id=$1 AND worker_generation=1 AND tenant_id=$2 AND user_id=$3 AND object_id=$4 AND status='staging'
 AND num_nonnulls(manifest_record,manifest_digest,ciphertext_bytes,ciphertext_digest,sealed_at,published_at,
 erasure_operation_id,erasure_generation,erasure_reason,erasure_requested_at,erasure_deadline,erasure_legal_hold_version)=0`,
		hotExport, "tenant-hot", "user-4", objectID, []byte(`{}`), make([]byte, 32))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("prepare one scoped synthetic sealed query fixture", tag.RowsAffected(), err)
	}
	restored := false
	restore := func() {
		t.Helper()
		if restored {
			return
		}
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		tag, err := conn.Exec(cleanup, `UPDATE identity.privacy_export_objects SET status='staging',manifest_record=NULL,
 manifest_digest=NULL,ciphertext_bytes=NULL,ciphertext_digest=NULL,sealed_at=NULL,published_at=NULL,
 erasure_operation_id=NULL,erasure_generation=NULL,erasure_reason=NULL,erasure_requested_at=NULL,
 erasure_deadline=NULL,erasure_legal_hold_version=NULL
 WHERE export_id=$1 AND worker_generation=1 AND tenant_id=$2 AND user_id=$3 AND object_id=$4`,
			hotExport, "tenant-hot", "user-4", objectID)
		if err != nil || tag.RowsAffected() != 1 {
			t.Error("restore scoped publication query fixture", tag.RowsAffected(), err)
			return
		}
		restored = true
	}
	defer restore()
	assertCorpus := func(sealed int) {
		t.Helper()
		var objects, staging, actualSealed, metadata, jobs, running, ready int
		if err := conn.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE status='staging'),
 count(*) FILTER(WHERE status='sealed'),count(*) FILTER(WHERE published_at IS NOT NULL OR erasure_operation_id IS NOT NULL),
 (SELECT count(*) FROM identity.privacy_export_jobs),
 (SELECT count(*) FROM identity.privacy_export_jobs WHERE status='running'),
 (SELECT count(*) FROM identity.privacy_export_jobs WHERE status='ready') FROM identity.privacy_export_objects`).Scan(
			&objects, &staging, &actualSealed, &metadata, &jobs, &running, &ready); err != nil ||
			objects != 9999 || staging != 9999-sealed || actualSealed != sealed || metadata != 0 || jobs != 20512 || running != 10000 || ready != 0 {
			t.Fatal("publication probe changed the retained object/job corpus", objects, staging, actualSealed, metadata, jobs, running, ready, err)
		}
	}
	assertCorpus(1)
	t.Logf("publication columns:\n%s", columns)
	t.Log("Publication is a new operation; these samples measure incremental statement cost, not a speedup or an invented predecessor. Existing worker/seal reads remain measured by the parent. Reuse the analyzed native 20,512-job/9,999-object corpus, normal planner and reserved pgx connection. One hot staging object is temporarily shape-valid sealed; the sparse object remains staging. One discarded warmup and three warm client samples; all measured writes and plans roll back. No authority, production, cold-cache, contention, whole PublishObject, commit/durability or churn-equilibrium claim; unchanged job-lock/journal/clock statements already measured by the parent are not duplicated.")
	t.Log("Erasure-status object reads compare only the new read/lock projection with the existing publication-object lock, using identical hot, sparse, missing, wrong-tenant and wrong-generation native string bindings. This does not measure the whole authenticated status reader or production pressure. The pending-row projection is checked after the existing rolled-back erasure schedule; the synthetic seal is not authenticated export evidence.")

	publishArgs := func(key []any, lower, upper time.Time) []any {
		selectedObject := objectID
		if key[0] == sparseExport {
			selectedObject = sparseObjectID
		}
		return append(append([]any(nil), key...), selectedObject, lower, upper)
	}
	erasureArgs := func(key []any, state, previous string) []any {
		selectedObject := objectID
		if key[0] == sparseExport {
			selectedObject = sparseObjectID
		}
		return append(append([]any(nil), key...), selectedObject, state, "AgICAgICAgICAgICAgICAg", "authority-changed", now, now.Add(24*time.Hour), "1", previous)
	}
	jobArgs := func(export, tenant, user, previous, generation string) []any {
		return []any{export, tenant, user, previous, "ready", generation}
	}
	prepareHoldRelease := func(t *testing.T, tx pgx.Tx, name string) {
		t.Helper()
		if name != "archive-hold-release-hot" {
			return
		}
		// Only prepare the one native predecessor. The enclosing probe is rolled back.
		tag, err := tx.Exec(ctx, applyPrivacyArchiveHoldSQL, "tenant-hot", "user-4", true, "1")
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("prepare the placed archive hold for the release query", err)
		}
	}
	for _, query := range []struct {
		name, sql, relation string
		args                []any
		want                int
		exec                bool
	}{
		{"publication-user-hot", lockPrivacyPublicationUserSQL, "users", []any{"tenant-hot", "user-4"}, 1, false},
		{"publication-user-sparse", lockPrivacyPublicationUserSQL, "users", []any{"tenant-2", "user-16002"}, 1, false},
		{"publication-user-missing", lockPrivacyPublicationUserSQL, "users", []any{"tenant-hot", "user-absent"}, 0, false},
		{"publication-object-hot", lockPrivacyPublicationObjectSQL, "privacy_export_objects", hotObject, 1, false},
		{"publication-object-sparse", lockPrivacyPublicationObjectSQL, "privacy_export_objects", sparseObject, 1, false},
		{"publication-object-missing", lockPrivacyPublicationObjectSQL, "privacy_export_objects", missingObject, 0, false},
		{"publication-object-wrong-tenant", lockPrivacyPublicationObjectSQL, "privacy_export_objects", wrongTenantObject, 0, false},
		{"publication-object-wrong-generation", lockPrivacyPublicationObjectSQL, "privacy_export_objects", wrongGenerationObject, 0, false},
		{"erasure-status-object-hot", lockScheduledExportErasureSQL, "privacy_export_objects", hotObject, 1, false},
		{"erasure-status-object-sparse", lockScheduledExportErasureSQL, "privacy_export_objects", sparseObject, 1, false},
		{"erasure-status-object-missing", lockScheduledExportErasureSQL, "privacy_export_objects", missingObject, 0, false},
		{"erasure-status-object-wrong-tenant", lockScheduledExportErasureSQL, "privacy_export_objects", wrongTenantObject, 0, false},
		{"erasure-status-object-wrong-generation", lockScheduledExportErasureSQL, "privacy_export_objects", wrongGenerationObject, 0, false},
		{"publication-write-hot", publishPrivacyWorkerObjectSQL, "privacy_export_objects", publishArgs(hotObject, now.Add(-time.Minute), now.Add(time.Minute)), 1, false},
		{"publication-write-sparse-staging", publishPrivacyWorkerObjectSQL, "privacy_export_objects", publishArgs(sparseObject, now.Add(-time.Minute), now.Add(time.Minute)), 0, false},
		{"publication-write-missing", publishPrivacyWorkerObjectSQL, "privacy_export_objects", publishArgs(missingObject, now.Add(-time.Minute), now.Add(time.Minute)), 0, false},
		{"publication-write-expired", publishPrivacyWorkerObjectSQL, "privacy_export_objects", publishArgs(hotObject, now.Add(-time.Minute), now.Add(-time.Second)), 0, false},
		{"publication-erasure-hot", requestPrivacyPublicationErasureSQL, "privacy_export_objects", erasureArgs(hotObject, "erasure-pending", "sealed"), 1, true},
		{"publication-erasure-held", requestPrivacyPublicationErasureSQL, "privacy_export_objects", erasureArgs(hotObject, "retained-encrypted-under-hold", "sealed"), 1, true},
		{"publication-erasure-sparse-staging", requestPrivacyPublicationErasureSQL, "privacy_export_objects", erasureArgs(sparseObject, "erasure-pending", "sealed"), 0, true},
		{"publication-erasure-missing", requestPrivacyPublicationErasureSQL, "privacy_export_objects", erasureArgs(missingObject, "erasure-pending", "sealed"), 0, true},
		{"publication-erasure-status-changed", requestPrivacyPublicationErasureSQL, "privacy_export_objects", erasureArgs(hotObject, "erasure-pending", "published"), 0, true},
		{"publication-job-hot", updatePrivacyPublicationJobSQL, "privacy_export_jobs", jobArgs(hotExport, "tenant-hot", "user-4", "running", "1"), 1, true},
		{"publication-job-sparse", updatePrivacyPublicationJobSQL, "privacy_export_jobs", jobArgs(sparseExport, "tenant-2", "user-16002", "running", "1"), 1, true},
		{"publication-job-missing", updatePrivacyPublicationJobSQL, "privacy_export_jobs", jobArgs(missingExport, "tenant-hot", "user-4", "running", "1"), 0, true},
		{"publication-job-status-changed", updatePrivacyPublicationJobSQL, "privacy_export_jobs", jobArgs(hotExport, "tenant-hot", "user-4", "ready", "1"), 0, true},
		{"publication-job-wrong-generation", updatePrivacyPublicationJobSQL, "privacy_export_jobs", jobArgs(hotExport, "tenant-hot", "user-4", "running", "2"), 0, true},
		{"publication-job-wrong-tenant", updatePrivacyPublicationJobSQL, "privacy_export_jobs", jobArgs(hotExport, "tenant-absent", "user-4", "running", "1"), 0, true},
		{"worker-failure-job-hot", updatePrivacyPublicationJobSQL, "privacy_export_jobs", []any{hotExport, "tenant-hot", "user-4", "running", "failed", "1"}, 1, true},
		{"worker-failure-job-wrong-generation", updatePrivacyPublicationJobSQL, "privacy_export_jobs", []any{hotExport, "tenant-hot", "user-4", "running", "failed", "2"}, 0, true},
		{"archive-hold-place-hot", applyPrivacyArchiveHoldSQL, "users", []any{"tenant-hot", "user-4", true, "1"}, 1, true},
		{"archive-hold-place-sparse", applyPrivacyArchiveHoldSQL, "users", []any{"tenant-2", "user-16002", true, "1"}, 1, true},
		{"archive-hold-place-missing", applyPrivacyArchiveHoldSQL, "users", []any{"tenant-hot", "user-absent", true, "1"}, 0, true},
		{"archive-hold-place-stale", applyPrivacyArchiveHoldSQL, "users", []any{"tenant-hot", "user-4", true, "2"}, 0, true},
		{"archive-hold-release-hot", applyPrivacyArchiveHoldSQL, "users", []any{"tenant-hot", "user-4", false, "2"}, 1, true},
		{"archive-hold-confirm-current", currentPrivacyArchiveHoldReleaseSQL, "users", []any{"tenant-hot", "user-4", "1"}, 1, false},
		{"archive-hold-confirm-stale", currentPrivacyArchiveHoldReleaseSQL, "users", []any{"tenant-2", "user-16002", "2"}, 0, false},
		{"archive-hold-subject-lock-hot", lockPrivacyArchiveHoldSubjectsSQL, "users", []any{"tenant-hot", "user-4", "user-5"}, 2, false},
		{"archive-hold-subject-lock-sparse", lockPrivacyArchiveHoldSubjectsSQL, "users", []any{"tenant-2", "user-16002", "user-16003"}, 1, false},
		{"archive-hold-subject-lock-same", lockPrivacyArchiveHoldSubjectsSQL, "users", []any{"tenant-hot", "user-4", "user-4"}, 1, false},
		{"archive-hold-current-export-dense", previousPrivacyArchiveHoldExportSQL, "privacy_export_jobs", []any{"tenant-hot", "user-1", "512"}, 1, false},
		{"archive-hold-current-export-sparse", previousPrivacyArchiveHoldExportSQL, "privacy_export_jobs", []any{"tenant-2", "user-16002", "1"}, 1, false},
		{"archive-hold-current-export-absent", previousPrivacyArchiveHoldExportSQL, "privacy_export_jobs", []any{"tenant-hot", "user-1", "514"}, 0, false},
	} {
		t.Run(query.name, func(t *testing.T) {
			t.Logf("synthetic native bindings=%#v", query.args)
			if !query.exec {
				probePrivacyWorkerSealStatement(t, ctx, conn, query.sql, query.args, query.want)
			} else {
				statement, err := conn.Prepare(ctx, "", query.sql)
				if err != nil {
					t.Fatal("describe native publication write", err)
				}
				types := make([]string, len(query.args))
				for i, arg := range query.args {
					types[i] = fmt.Sprintf("%T", arg)
				}
				t.Logf("publication SQL=%s; native binding types=%v; PostgreSQL OIDs=%v", query.sql, types, statement.ParamOIDs)
			}
			for sample := 0; sample <= 3; sample++ {
				if query.exec {
					func() {
						tx, err := conn.Begin(ctx)
						if err != nil {
							t.Fatal("begin bounded publication probe", err)
						}
						defer func() {
							cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
							defer done()
							if err := tx.Rollback(cleanup); err != nil {
								t.Error("rollback publication probe", err)
							}
						}()
						if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
							t.Fatal("bound publication probe", err)
						}
						prepareHoldRelease(t, tx, query.name)
						started := time.Now()
						tag, err := tx.Exec(ctx, query.sql, query.args...)
						elapsed := time.Since(started)
						if err != nil || tag.RowsAffected() != int64(query.want) {
							t.Fatal("publication affected-row mismatch", tag.RowsAffected(), query.want, err)
						}
						if sample != 0 {
							t.Logf("sample=%d; statement client elapsed=%s; affected=%d; excludes transaction setup, plan collection and rollback", sample, elapsed, tag.RowsAffected())
						}
						if query.name == "publication-erasure-hot" {
							rows, err := tx.Query(ctx, lockScheduledExportErasureSQL, hotObject...)
							if err != nil {
								t.Fatal("read scheduled pending-erasure projection", err)
							}
							values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([]any, error) { return row.Values() })
							if err != nil || len(values) != 1 || len(values[0]) != 18 {
								t.Fatal("pending-erasure projection row mismatch", values, err)
							}
							row := values[0]
							requestedAt, requestedOK := row[15].(time.Time)
							deadline, deadlineOK := row[16].(time.Time)
							if row[0] != objectID || row[5] != "erasure-pending" || row[12] != "AgICAgICAgICAgICAgICAg" ||
								row[13] != "1" || row[14] != "authority-changed" || row[17] != "1" ||
								!requestedOK || !requestedAt.Equal(now) || !deadlineOK || !deadline.Equal(now.Add(24*time.Hour)) {
								t.Fatal("pending-erasure projection changed scheduled metadata", row)
							}
						}
					}()
				}
				func() {
					tx, err := conn.Begin(ctx)
					if err != nil {
						t.Fatal("begin publication executed plan", err)
					}
					defer func() {
						cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
						defer done()
						if err := tx.Rollback(cleanup); err != nil {
							t.Error("rollback publication executed plan", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
						t.Fatal("bound publication executed plan", err)
					}
					prepareHoldRelease(t, tx, query.name)
					rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query.sql, query.args...)
					if err != nil {
						t.Fatal("execute native publication plan", err)
					}
					lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
					plan := strings.Join(lines, "\n")
					pointIndex := strings.Contains(plan, "Index Scan using "+query.relation+"_pkey")
					if query.relation == "privacy_export_jobs" {
						pointIndex = pointIndex || strings.Contains(plan, "Index Scan using privacy_export_jobs_export_id_key")
					}
					if query.sql == previousPrivacyArchiveHoldExportSQL {
						// The subject can have many exports, but each epoch has one exact job.
						const epochIndex = "privacy_export_jobs_tenant_id_user_id_privacy_epoch_key"
						var scopeOnIndex bool
						for line := range strings.SplitSeq(plan, "\n") {
							if strings.Contains(line, "Index Cond:") && strings.Contains(line, "tenant_id") && strings.Contains(line, "user_id") && strings.Contains(line, "privacy_epoch") {
								scopeOnIndex = true
							}
						}
						pointIndex = (strings.Contains(plan, "Index Scan using "+epochIndex) || strings.Contains(plan, "Index Only Scan using "+epochIndex)) && scopeOnIndex
					}
					if query.relation == "privacy_export_objects" {
						pointIndex = pointIndex || strings.Contains(plan, "Index Scan using privacy_export_objects_object_id_key")
					}
					if query.sql == lockPrivacyArchiveHoldSubjectsSQL {
						// Two point lookups may use an exact bitmap and a bounded
						// sort to preserve the same lock order across plans.
						var scopeOnIndex bool
						for line := range strings.SplitSeq(plan, "\n") {
							if strings.Contains(line, "Index Cond:") && strings.Contains(line, "tenant_id") && strings.Contains(line, "user_id") {
								scopeOnIndex = true
							}
						}
						pointIndex = (pointIndex || strings.Contains(plan, "Bitmap Index Scan on users_pkey")) &&
							scopeOnIndex && !strings.Contains(plan, "lossy=")
					}
					if err != nil || !pointIndex || !strings.Contains(plan, "Index Cond:") || strings.Contains(plan, "Seq Scan") {
						t.Fatal("publication query lost its unique point-access path", plan, err)
					}
					if query.sql == lockScheduledExportErasureSQL || query.sql == lockPrivacyPublicationObjectSQL || query.sql == lockPrivacyArchiveHoldSubjectsSQL {
						// PostgreSQL 18 prints actual row counts with two decimal places.
						actualRows := fmt.Sprintf("rows=%d loops=1", query.want)
						actualRowsDecimal := fmt.Sprintf("rows=%d.00 loops=1", query.want)
						if len(lines) == 0 || !strings.Contains(lines[0], actualRows) && !strings.Contains(lines[0], actualRowsDecimal) {
							t.Fatal("read/lock plan returned unexpected actual rows", query.want, plan)
						}
					}
					if sample != 0 {
						t.Logf("sample=%d; instrumented server execution, actual rows, examined work and buffers:\n%s", sample, plan)
					}
				}()
			}
		})
	}
	assertCorpus(1)
	restore()
	assertCorpus(0)
}
