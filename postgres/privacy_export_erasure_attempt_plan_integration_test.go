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

func verifyPrivacyErasureAttemptPlans(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	assertCorpus := func(attempts int) {
		t.Helper()
		var objects, staging, metadata, jobs, running, actualAttempts, unfinished int
		if err := conn.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE status='staging'),
 count(*) FILTER(WHERE num_nonnulls(manifest_record,manifest_digest,ciphertext_bytes,ciphertext_digest,sealed_at,
 published_at,erasure_operation_id,erasure_generation,erasure_reason,erasure_requested_at,erasure_deadline,erasure_legal_hold_version)<>0),
 (SELECT count(*) FROM identity.privacy_export_jobs),
 (SELECT count(*) FROM identity.privacy_export_jobs WHERE status='running'),
 (SELECT count(*) FROM identity.privacy_export_erasure_attempts),
 (SELECT count(*) FROM identity.privacy_export_erasure_attempts WHERE observed_at IS NULL AND evidence IS NULL)
 FROM identity.privacy_export_objects`).Scan(&objects, &staging, &metadata, &jobs, &running, &actualAttempts, &unfinished); err != nil ||
			objects != 9999 || staging != 9999 || metadata != 0 || jobs != 20512 || running != 10000 || actualAttempts != attempts || unfinished != attempts {
			t.Fatal("attempt probe changed the retained corpus", objects, staging, metadata, jobs, running, actualAttempts, unfinished, err)
		}
	}
	assertCorpus(0)
	// These are shape-valid query rows, not authenticated erasure requests.
	// Leave two existing objects without attempts for the exact INSERT probes.
	const cohort = `INSERT INTO identity.privacy_export_erasure_attempts
 (operation_id,export_id,object_generation,erasure_generation,legal_hold_version,manifest_digest,object_ref_digest,
 snapshot_digest,privacy_epoch,reservation_claim_id,reserved_at,started_at)
 SELECT object_id,export_id,worker_generation,1,1,
 CASE WHEN tenant_id='tenant-hot' THEN decode(repeat('04',32),'hex') END,object_ref_digest,
 snapshot_digest,privacy_epoch,claim_id,created_at,
 timestamptz '2099-01-01 00:01:00+00'
 FROM identity.privacy_export_objects WHERE user_id NOT IN ('user-6','user-16010');
 ANALYZE identity.privacy_export_erasure_attempts;`
	seedCtx, cancelSeed := context.WithTimeout(ctx, 10*time.Second)
	_, seedErr := conn.Exec(seedCtx, cohort)
	cancelSeed()
	if seedErr != nil {
		t.Fatal("seed analyzed attempt query corpus", seedErr)
	}
	restored := false
	restore := func() {
		t.Helper()
		if restored {
			return
		}
		cleanup, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		tag, err := conn.Exec(cleanup, `DELETE FROM identity.privacy_export_erasure_attempts a
 USING identity.privacy_export_objects o WHERE a.operation_id=o.object_id AND a.export_id=o.export_id
 AND a.object_generation=o.worker_generation AND a.erasure_generation=1`)
		if err != nil || tag.RowsAffected() != 9997 {
			t.Error("restore scoped synthetic attempt corpus", tag.RowsAffected(), err)
			return
		}
		restored = true
	}
	defer restore()
	assertCorpus(9997)
	var columns, indexes string
	var uniqueAttemptIndexes []string
	var hotAttempts, otherAttempts, sealedAttempts, unsealedAttempts int
	if err := conn.QueryRow(ctx, `SELECT
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name='privacy_export_erasure_attempts'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename='privacy_export_erasure_attempts'),
 (SELECT array_agg(c.relname::text ORDER BY c.relname) FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
 WHERE i.indrelid='identity.privacy_export_erasure_attempts'::regclass AND i.indisunique AND i.indisvalid),
 count(*) FILTER(WHERE o.tenant_id='tenant-hot'),count(*) FILTER(WHERE o.tenant_id<>'tenant-hot'),
 count(*) FILTER(WHERE a.manifest_digest IS NOT NULL),count(*) FILTER(WHERE a.manifest_digest IS NULL)
 FROM identity.privacy_export_erasure_attempts a JOIN identity.privacy_export_objects o
 ON (o.export_id,o.worker_generation)=(a.export_id,a.object_generation)`).Scan(&columns, &indexes, &uniqueAttemptIndexes, &hotAttempts, &otherAttempts, &sealedAttempts, &unsealedAttempts); err != nil || hotAttempts != 7998 || otherAttempts != 1999 || sealedAttempts != 7998 || unsealedAttempts != 1999 || len(uniqueAttemptIndexes) != 2 {
		t.Fatal("inspect representative attempt distribution and schema", hotAttempts, otherAttempts, sealedAttempts, unsealedAttempts, err)
	}
	t.Logf("attempts=9997 hot-tenant=7998 sealed=7998 other-tenants=1999 unsealed=1999; attempt columns:\n%s\nindexes:\n%s", columns, indexes)
	t.Log("New attempt statements have no predecessor. Reuse the parent's engine, analyzed 20,512-job/9,999-object corpus, reserved connection and normal planner. Synthetic attempts are not authenticated erasure evidence. Native string, []byte and time.Time bindings; one discarded warmup and three warm client and instrumented engine samples. Every measured write and executed plan rolls back. The INSERT has no zero-row branch: duplicate and missing-parent errors are not alternate access plans. No production, cold-cache, contention, whole-consumer, storage-I/O, commit/durability or churn-equilibrium claim; existing owner/job/object-lock and clock costs remain measured by the parent.")

	startedAt := time.Date(2099, 1, 1, 0, 1, 0, 0, time.UTC)
	observedAt := startedAt.Add(time.Second)
	manifestDigest := make([]byte, 32)
	objectDigest := make([]byte, 32)
	for i := range manifestDigest {
		manifestDigest[i], objectDigest[i] = 4, 3
	}
	for _, target := range []struct {
		name, tenant         string
		number, insertNumber int
		sealed               bool
	}{
		{"hot", "tenant-hot", 4, 6, true},
		{"sparse", "tenant-2", 16002, 16010, false},
	} {
		t.Run("erasure-attempt-"+target.name, func(t *testing.T) {
			objectID := func(number int) string {
				var raw [16]byte
				raw[14], raw[15] = byte(number>>8), byte(number&255)
				return base64.RawURLEncoding.EncodeToString(raw[:])
			}
			exportID := func(number int) string {
				text := fmt.Sprint(number)
				return strings.Repeat("A", 22-len(text)) + text
			}
			operation, export, object := objectID(target.number), exportID(target.number), objectID(target.number)
			user := func(number int) string { return fmt.Sprintf("user-%d", number) }
			probeInitialExpiryConfirmation(t, ctx, conn, uniqueAttemptIndexes, target.tenant,
				exportID(target.insertNumber), user(target.insertNumber), objectID(target.insertNumber), export, user(target.number), operation)
			var manifest, manifestRecord, wrongSealShape any
			wrongSealShape = manifestDigest
			if target.sealed {
				manifest, manifestRecord = manifestDigest, []byte(`{}`)
				wrongSealShape = nil
			}
			attemptArgs := func(number int) []any {
				var snapshot []byte
				var epoch, claim string
				var reservedAt time.Time
				if err := conn.QueryRow(ctx, `SELECT snapshot_digest,privacy_epoch::text,claim_id,created_at
 FROM identity.privacy_export_objects WHERE export_id=$1 AND worker_generation=1`, exportID(number)).Scan(&snapshot, &epoch, &claim, &reservedAt); err != nil {
					t.Fatal("read exact native reservation bindings", err)
				}
				return []any{objectID(number), exportID(number), "1", "1", "1", manifest, objectDigest, snapshot, epoch, claim, reservedAt}
			}
			readArgs := attemptArgs(target.number)
			armArgs := append(attemptArgs(target.insertNumber), startedAt)
			moveArgs := []any{export, "1", target.tenant, fmt.Sprintf("user-%d", target.number), object, operation, "1", "erasure-pending", "erasure-outcome-unknown"}
			erasedArgs := append(append([]any(nil), moveArgs[:7]...), "erasure-outcome-unknown", "erased")
			changed := func(args []any, index int, value any) []any {
				copy := append([]any(nil), args...)
				copy[index] = value
				return copy
			}
			preparePending := func(t *testing.T, tx pgx.Tx) {
				t.Helper()
				tag, err := tx.Exec(ctx, `UPDATE identity.privacy_export_objects SET status='erasure-pending',
 manifest_record=$6,manifest_digest=$7,ciphertext_bytes=CASE WHEN $7::bytea IS NULL THEN NULL ELSE 1024 END,
 ciphertext_digest=$7,sealed_at=CASE WHEN $7::bytea IS NULL THEN NULL ELSE created_at END,
 erasure_operation_id=$5,erasure_generation=1,erasure_reason='authority-changed',
 erasure_requested_at=$8,erasure_deadline=$9,erasure_legal_hold_version=1
 WHERE export_id=$1 AND worker_generation=1 AND tenant_id=$2 AND user_id=$3 AND object_id=$4 AND status='staging'`,
					export, target.tenant, fmt.Sprintf("user-%d", target.number), object, operation, manifestRecord, manifest, startedAt, startedAt.Add(time.Hour))
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("prepare scoped pending object for native state movement", tag.RowsAffected(), err)
				}
			}
			prepareUnknown := func(t *testing.T, tx pgx.Tx) {
				t.Helper()
				preparePending(t, tx)
				if tag, err := tx.Exec(ctx, moveExportErasureStateSQL, moveArgs...); err != nil || tag.RowsAffected() != 1 {
					t.Fatal("move native pending object to unknown before completion", tag.RowsAffected(), err)
				}
			}
			prepareEvidence := func(t *testing.T, tx pgx.Tx) {
				t.Helper()
				prepareUnknown(t, tx)
				if tag, err := tx.Exec(ctx, finishExportErasureAttemptSQL, operation, observedAt, "confirmed-absent"); err != nil || tag.RowsAffected() != 1 {
					t.Fatal("record native absence evidence before terminal state movement", tag.RowsAffected(), err)
				}
			}
			prepareErased := func(t *testing.T, tx pgx.Tx) {
				t.Helper()
				prepareEvidence(t, tx)
				if tag, err := tx.Exec(ctx, moveExportErasureStateSQL, erasedArgs...); err != nil || tag.RowsAffected() != 1 {
					t.Fatal("complete native erased state before replay", tag.RowsAffected(), err)
				}
			}
			prepareHeld := func(heldOperation, priorGeneration string) func(*testing.T, pgx.Tx) {
				return func(t *testing.T, tx pgx.Tx) {
					t.Helper()
					preparePending(t, tx)
					tag, err := tx.Exec(ctx, `UPDATE identity.privacy_export_objects SET status='retained-encrypted-under-hold',
 erasure_operation_id=$2,erasure_generation=$3::numeric
 WHERE export_id=$1 AND worker_generation=1 AND status='erasure-pending'`, export, heldOperation, priorGeneration)
					if err != nil || tag.RowsAffected() != 1 {
						t.Fatal("prepare exact held generation for the successor point plan", err)
					}
				}
			}
			heldOperation := objectID(target.insertNumber)
			resumeArgs := []any{export, "1", target.tenant, fmt.Sprintf("user-%d", target.number), heldOperation, "2", "1",
				strings.Repeat("Z", 21) + "Q", "2", observedAt, observedAt.Add(24 * time.Hour)}
			attemptedResume := changed(changed(resumeArgs, 4, operation), 5, "1")
			for _, query := range []struct {
				name, sql, relation string
				args                []any
				want                int
				prepare             func(*testing.T, pgx.Tx)
			}{
				{"arm", armExportErasureAttemptSQL, "", armArgs, 1, nil},
				{"read", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", readArgs, 1, nil},
				{"read-missing", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 0, strings.Repeat("Z", 21)+"Q"), 0, nil},
				{"read-wrong-export", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 1, strings.Repeat("Z", 22)), 0, nil},
				{"read-wrong-object-generation", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 2, "2"), 0, nil},
				{"read-wrong-erasure-generation", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 3, "2"), 0, nil},
				{"read-wrong-hold-version", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 4, "2"), 0, nil},
				{"read-wrong-manifest", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 5, objectDigest), 0, nil},
				{"read-wrong-seal-shape", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 5, wrongSealShape), 0, nil},
				{"read-wrong-object-reference", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 6, manifestDigest), 0, nil},
				{"read-wrong-snapshot", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 7, objectDigest), 0, nil},
				{"read-wrong-privacy-epoch", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 8, "2"), 0, nil},
				{"read-wrong-reservation-claim", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 9, objectID(target.insertNumber)), 0, nil},
				{"read-wrong-reserved-at", readExportErasureAttemptSQL, "privacy_export_erasure_attempts", changed(readArgs, 10, readArgs[10].(time.Time).Add(time.Microsecond)), 0, nil},
				{"finish-acknowledged", finishExportErasureAttemptSQL, "privacy_export_erasure_attempts", []any{operation, observedAt, "delete-acknowledged"}, 1, prepareUnknown},
				{"finish-absent", finishExportErasureAttemptSQL, "privacy_export_erasure_attempts", []any{operation, observedAt, "confirmed-absent"}, 1, prepareUnknown},
				{"finish-missing", finishExportErasureAttemptSQL, "privacy_export_erasure_attempts", []any{strings.Repeat("Z", 21) + "Q", observedAt, "confirmed-absent"}, 0, nil},
				{"finish-before-start", finishExportErasureAttemptSQL, "privacy_export_erasure_attempts", []any{operation, startedAt.Add(-time.Microsecond), "confirmed-absent"}, 0, prepareUnknown},
				{"finish-already-observed", finishExportErasureAttemptSQL, "privacy_export_erasure_attempts", []any{operation, observedAt, "confirmed-absent"}, 0, prepareErased},
				{"move-pending-unknown", moveExportErasureStateSQL, "privacy_export_objects", moveArgs, 1, preparePending},
				{"move-unknown-erased", moveExportErasureStateSQL, "privacy_export_objects", erasedArgs, 1, prepareEvidence},
				{"move-missing", moveExportErasureStateSQL, "privacy_export_objects", changed(moveArgs, 0, strings.Repeat("Z", 22)), 0, preparePending},
				{"move-wrong-worker-generation", moveExportErasureStateSQL, "privacy_export_objects", changed(moveArgs, 1, "2"), 0, preparePending},
				{"move-wrong-tenant", moveExportErasureStateSQL, "privacy_export_objects", changed(moveArgs, 2, "tenant-absent"), 0, preparePending},
				{"move-wrong-subject", moveExportErasureStateSQL, "privacy_export_objects", changed(moveArgs, 3, "user-absent"), 0, preparePending},
				{"move-wrong-object", moveExportErasureStateSQL, "privacy_export_objects", changed(moveArgs, 4, objectID(target.insertNumber)), 0, preparePending},
				{"move-wrong-operation", moveExportErasureStateSQL, "privacy_export_objects", changed(moveArgs, 5, objectID(target.insertNumber)), 0, preparePending},
				{"move-wrong-generation", moveExportErasureStateSQL, "privacy_export_objects", changed(moveArgs, 6, "2"), 0, preparePending},
				{"move-stale-state", moveExportErasureStateSQL, "privacy_export_objects", changed(moveArgs, 7, "erasure-outcome-unknown"), 0, preparePending},
				{"resume-held", resumeHeldExportErasureSQL, "privacy_export_objects", resumeArgs, 1, prepareHeld(heldOperation, "2")},
				{"resume-missing", resumeHeldExportErasureSQL, "privacy_export_objects", changed(resumeArgs, 0, strings.Repeat("Z", 22)), 0, prepareHeld(heldOperation, "2")},
				{"resume-stale-hold", resumeHeldExportErasureSQL, "privacy_export_objects", changed(resumeArgs, 6, "3"), 0, prepareHeld(heldOperation, "2")},
				{"resume-attempted", resumeHeldExportErasureSQL, "privacy_export_objects", attemptedResume, 0, prepareHeld(operation, "1")},
			} {
				t.Run(query.name, func(t *testing.T) {
					isRead := query.sql == readExportErasureAttemptSQL
					if isRead {
						readCtx, done := context.WithTimeout(ctx, 2*time.Second)
						defer done()
						probePrivacyWorkerSealStatement(t, readCtx, conn, query.sql, query.args, query.want)
					}
					statement, err := conn.Prepare(ctx, "", query.sql)
					if err != nil {
						t.Fatal("describe native attempt statement", err)
					}
					types := make([]string, len(query.args))
					for i, arg := range query.args {
						types[i] = fmt.Sprintf("%T", arg)
					}
					t.Logf("exact SQL=%s; native binding types=%v; PostgreSQL OIDs=%v; synthetic bindings=%#v", query.sql, types, statement.ParamOIDs, query.args)
					for sample := 0; sample <= 3; sample++ {
						for _, explain := range []bool{false, true} {
							if isRead && !explain {
								continue // The existing native read helper supplies the client samples.
							}
							func() {
								tx, err := conn.Begin(ctx)
								if err != nil {
									t.Fatal("begin bounded attempt sample", err)
								}
								defer func() {
									cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
									defer done()
									if err := tx.Rollback(cleanup); err != nil {
										t.Error("rollback attempt sample", err)
									}
								}()
								if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
									t.Fatal("bound attempt sample", err)
								}
								if query.prepare != nil {
									query.prepare(t, tx)
								}
								if explain {
									rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query.sql, query.args...)
									if err != nil {
										t.Fatal("execute native attempt plan", err)
									}
									lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
									plan := strings.Join(lines, "\n")
									if err != nil || strings.Contains(plan, "Seq Scan") {
										t.Fatal("collect normal attempt plan without relation scan", plan, err)
									}
									if query.sql == resumeHeldExportErasureSQL && query.name == "resume-held" {
										indexedAttempt := false
										for _, index := range uniqueAttemptIndexes {
											indexedAttempt = indexedAttempt || strings.Contains(plan, "Index Only Scan using "+index) || strings.Contains(plan, "Index Scan using "+index)
										}
										if !indexedAttempt || !strings.Contains(plan, "erasure_generation =") {
											t.Fatal("held resume must use an indexed predecessor attempt lookup", plan)
										}
									}
									if query.relation == "" {
										if !strings.Contains(plan, "Insert on privacy_export_erasure_attempts") || !strings.Contains(plan, "Result") {
											t.Fatal("attempt INSERT lost its single-row input plan", plan)
										}
									} else {
										pointIndex := strings.Contains(plan, "Index Scan using "+query.relation+"_pkey")
										if isRead {
											// Either unique key bounds this fully-qualified read to one row.
											for _, index := range uniqueAttemptIndexes {
												pointIndex = pointIndex || strings.Contains(plan, "Index Scan using "+index)
											}
										}
										if query.relation == "privacy_export_objects" {
											pointIndex = pointIndex || strings.Contains(plan, "Index Scan using privacy_export_objects_object_id_key")
										}
										if !pointIndex || !strings.Contains(plan, "Index Cond:") {
											t.Fatal("attempt statement lost its unique point-access path", plan)
										}
									}
									if isRead {
										actual := fmt.Sprintf("rows=%d loops=1", query.want)
										decimal := fmt.Sprintf("rows=%d.00 loops=1", query.want)
										if len(lines) == 0 || !strings.Contains(lines[0], actual) && !strings.Contains(lines[0], decimal) {
											t.Fatal("attempt read plan returned unexpected actual rows", query.want, plan)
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
									t.Fatal("attempt affected-row mismatch", tag.RowsAffected(), query.want, err)
								}
								if sample != 0 {
									t.Logf("sample=%d; statement client elapsed=%s; affected=%d; excludes setup, verification, plan collection and rollback", sample, elapsed, tag.RowsAffected())
								}
								if query.want == 1 && query.sql == moveExportErasureStateSQL {
									var status string
									if err := tx.QueryRow(ctx, `SELECT status FROM identity.privacy_export_objects WHERE export_id=$1 AND worker_generation=1`, export).Scan(&status); err != nil || status != query.args[8] {
										t.Fatal("native state movement did not persist its target", status, query.args[8], err)
									}
								}
								if query.want == 1 && (query.sql == armExportErasureAttemptSQL || query.sql == finishExportErasureAttemptSQL) {
									args := readArgs
									if query.sql == armExportErasureAttemptSQL {
										args = armArgs[:11]
									}
									var actualStarted time.Time
									var actualObserved *time.Time
									var evidence *string
									if err := tx.QueryRow(ctx, readExportErasureAttemptSQL, args...).Scan(&actualStarted, &actualObserved, &evidence); err != nil || !actualStarted.Equal(startedAt) {
										t.Fatal("native attempt projection did not retain exact start", actualStarted, err)
									}
									if query.sql == armExportErasureAttemptSQL && (actualObserved != nil || evidence != nil) {
										t.Fatal("arming fabricated completion evidence", actualObserved, evidence)
									}
									if query.sql == finishExportErasureAttemptSQL && (actualObserved == nil || !actualObserved.Equal(observedAt) || evidence == nil || *evidence != query.args[2]) {
										t.Fatal("completion projection lost exact absence evidence", actualObserved, evidence)
									}
								}
							}()
						}
					}
				})
			}
		})
	}
	assertCorpus(9997)
	restore()
	assertCorpus(0)
}

func probeInitialExpiryConfirmation(t *testing.T, ctx context.Context, conn *pgx.Conn, attemptIndexes []string, tenant, availableExport, availableUser, availableOperation, attemptedExport, attemptedUser, attemptedOperation string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal("begin bounded initial expiry plan witness", err)
	}
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if err := tx.Rollback(cleanup); err != nil {
			t.Error("rollback initial expiry plan witness", err)
		}
	}()
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("read isolated primary time", err)
	}
	// This rollback-only corpus exercises the actual parameterized SQL with
	// shape-valid publication metadata. It is not authenticated archive proof.
	for _, row := range [][3]string{{availableExport, availableUser, availableOperation}, {attemptedExport, attemptedUser, attemptedOperation}} {
		const shape = `UPDATE identity.privacy_export_objects SET status='erasure-pending',created_at=$5,published_at=$5,sealed_at=$5,
 manifest_record='{}',manifest_digest=object_ref_digest,ciphertext_digest=object_ref_digest,ciphertext_bytes=1024,
 erasure_operation_id=$4,erasure_generation=1,erasure_reason='lifetime-expired',
 erasure_requested_at=$6,erasure_deadline=$7,erasure_legal_hold_version=1
 WHERE export_id=$1 AND worker_generation=1 AND tenant_id=$2 AND user_id=$3 AND status='staging'`
		tag, err := tx.Exec(ctx, shape, row[0], tenant, row[1], row[2], now.Add(-time.Hour), now.Add(-time.Minute), now.Add(time.Hour))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("shape exact plan object", tag.RowsAffected(), err)
		}
	}
	expiry := now.Add(-15 * time.Minute)
	for _, point := range []struct {
		name, query string
		args        []any
		want        bool
	}{
		{"expiry-pending", confirmPrivacyExportInitialExpirySQL, []any{availableExport, "1", tenant, availableUser, expiry}, true},
		{"expiry-has-attempt", confirmPrivacyExportInitialExpirySQL, []any{attemptedExport, "1", tenant, attemptedUser, expiry}, false},
		{"expiry-unexpired", confirmPrivacyExportInitialExpirySQL, []any{availableExport, "1", tenant, availableUser, now.Add(time.Minute)}, false},
		{"expiry-missing", confirmPrivacyExportInitialExpirySQL, []any{strings.Repeat("Z", 22), "1", tenant, availableUser, expiry}, false},
		{"anonymization-pending", confirmPrivacyExportInitialAnonymizeSQL, []any{availableExport, "1", tenant, availableUser}, true},
		{"anonymization-has-attempt", confirmPrivacyExportInitialAnonymizeSQL, []any{attemptedExport, "1", tenant, attemptedUser}, false},
		{"anonymization-wrong-subject", confirmPrivacyExportInitialAnonymizeSQL, []any{availableExport, "1", tenant, attemptedUser}, false},
		{"anonymization-missing", confirmPrivacyExportInitialAnonymizeSQL, []any{strings.Repeat("Z", 22), "1", tenant, availableUser}, false},
	} {
		statement, err := conn.Prepare(ctx, "", point.query)
		if err != nil {
			t.Fatal("describe native initial erasure statement", err)
		}
		t.Logf("initial erasure %s exact SQL=%s; PostgreSQL parameter OIDs=%v", point.name, point.query, statement.ParamOIDs)
		for sample := range 4 {
			start := time.Now()
			var have bool
			if err := tx.QueryRow(ctx, point.query, point.args...).Scan(&have); err != nil || have != point.want {
				t.Fatal("initial erasure statement returned wrong eligibility", point.name, have, err)
			}
			if sample != 0 {
				t.Logf("initial erasure %s sample=%d client elapsed=%s eligible=%t; first four bindings are string, expiry adds time.Time", point.name, sample, time.Since(start), have)
			}
		}
		rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+point.query, point.args...)
		if err != nil {
			t.Fatal("explain exact initial expiry statement", err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		plan := strings.Join(lines, "\n")
		var indexedAttempt bool
		for _, index := range attemptIndexes {
			indexedAttempt = indexedAttempt || strings.Contains(plan, "Index Scan using "+index) || strings.Contains(plan, "Index Only Scan using "+index)
		}
		if err != nil || strings.Contains(plan, "Seq Scan") || !strings.Contains(plan, "Index Scan using privacy_export_objects_pkey") ||
			!indexedAttempt || !strings.Contains(plan, "object_generation =") {
			t.Fatal("initial erasure lost either existing bounded access path", plan, err)
		}
		t.Logf("initial erasure %s engine plan:\n%s", point.name, plan)
	}
}
