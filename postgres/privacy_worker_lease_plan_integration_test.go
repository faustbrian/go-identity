//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestPrivacyWorkerLeasePointQueriesAtScale(t *testing.T) {
	ctx, db := newPrivacyWorkerSchemaDatabase(t)
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal("migration backend", err)
	}
	source := PrivacyExportWorkerMigrationSource{
		Base: PrivacyExportJobMigrationSource{
			Base: PrivacyExportMigrationSource{
				Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11,
			}, Version: 12,
		}, Version: 13, ValidationVersion: 14,
	}
	objects := PrivacyExportObjectMigrationSource{Base: source, Version: 15}
	seals := PrivacyExportObjectSealMigrationSource{Base: objects, Version: 16, ValidationVersion: 17}
	publication := PrivacyExportObjectPublicationMigrationSource{Base: seals, Version: 18, ValidationVersion: 19}
	erasure := PrivacyExportErasureAttemptMigrationSource{Base: publication, Version: 20}
	cancellation := PrivacyExportObjectCancellationMigrationSource{Base: erasure, Version: 21, ValidationVersion: 22}
	fence := UserAnonymizeFenceMigrationSource{Base: cancellation, Version: 23, ValidationVersion: 24}
	runner, err := migrations.NewRunner(UserAnonymizeCascadeMigrationSource{Base: fence, Version: 25}, backend)
	if err != nil {
		t.Fatal("migration runner", err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply actual worker migration history", err)
	}
	connection, err := db.Conn(ctx)
	if err != nil {
		t.Fatal("reserve isolated native runner", err)
	}
	defer connection.Close()
	if err := connection.Raw(func(driverConnection any) error {
		conn := driverConnection.(*stdlib.Conn).Conn()
		const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=16000 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'user-'||n::text,'active',1 FROM generate_series(1,20000) n;
INSERT INTO identity.privacy_export_jobs(
 tenant_id,user_id,export_id,command_id,privacy_epoch,status,requested_at,snapshot_digest,receipt,
 worker_claim_id,worker_generation,worker_lease_until,worker_deadline)
 SELECT tenant_id,user_id,lpad(n::text,22,'A'),lpad(n::text,22,'B'),1,
 CASE WHEN n%2=1 THEN 'queued' ELSE 'running' END,
 '2099-01-01 00:00:00+00',decode(repeat('01',32),'hex'),decode(repeat('02',512),'hex'),
 CASE WHEN n%2=0 THEN 'AQEBAQEBAQEBAQEBAQEBAQ' END,
 CASE WHEN n%2=0 THEN 1 END,
 CASE WHEN n%2=0 THEN timestamptz '2099-01-01 00:01:00+00' END,
 CASE WHEN n%2=0 THEN timestamptz '2099-01-01 00:10:00+00' END
 FROM identity.users CROSS JOIN LATERAL (SELECT substring(user_id FROM 6)::integer AS n) numbered;
INSERT INTO identity.privacy_export_jobs(
 tenant_id,user_id,export_id,command_id,privacy_epoch,status,requested_at,snapshot_digest,receipt)
 SELECT 'tenant-hot','user-1',lpad(n::text,22,'H'),lpad(n::text,22,'I'),n,'cancelled',
 '2099-01-01 00:00:00+00',decode(repeat('01',32),'hex'),decode(repeat('02',512),'hex')
 FROM generate_series(2,513) n;
ANALYZE identity.users; ANALYZE identity.privacy_export_jobs;`
		if _, err := conn.Exec(ctx, cohort); err != nil {
			t.Fatal("seed analyzed multi-tenant worker corpus", err)
		}
		var engine, columns, indexes string
		if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
  FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('users','privacy_export_jobs','privacy_export_objects')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='identity' AND tablename IN ('users','privacy_export_jobs','privacy_export_objects'))`).Scan(&engine, &columns, &indexes); err != nil {
			t.Fatal("inspect engine, actual column types and indexes", err)
		}
		assertCorpus := func(t *testing.T) {
			t.Helper()
			var users, jobs, hot, tenants, queued, running, changed int
			if err := conn.QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),count(*),
 count(*) FILTER(WHERE tenant_id='tenant-hot'),count(DISTINCT tenant_id),
 count(*) FILTER(WHERE status='queued'),count(*) FILTER(WHERE status='running'),
 count(*) FILTER(WHERE worker_claim_id IS NOT NULL AND
 (worker_claim_id<>'AQEBAQEBAQEBAQEBAQEBAQ' OR worker_generation<>1
  OR worker_lease_until<>timestamptz '2099-01-01 00:01:00+00'
  OR worker_deadline<>timestamptz '2099-01-01 00:10:00+00'))
 FROM identity.privacy_export_jobs`).Scan(&users, &jobs, &hot, &tenants, &queued, &running, &changed); err != nil || users != 20000 || jobs != 20512 || hot != 16512 || tenants != 9 || queued != 10000 || running != 10000 || changed != 0 {
				t.Fatal("worker corpus or rolled-back lease state changed", users, jobs, hot, tenants, queued, running, changed, err)
			}
		}
		assertCorpus(t)
		t.Logf("engine=%s; users=20000 jobs=20512 hot-tenant=16512 other-tenants=8 queued=10000 running=10000; selected hot subject has 512 historical cancellations; columns:\n%s\nindexes:\n%s", engine, columns, indexes)
		t.Log("New lease statements have no predecessor. Real migration schema, synthetic 512-byte receipts, normal planner, native pgx string/time.Time bindings, one reserved connection, one discarded warmup and three warm samples. Timings exclude transaction setup, plan collection, verification and rollback; no production, cold-cache, lock-contention, whole Claim/Heartbeat, commit/durability or churn-equilibrium claim. This fixture grants no admission or worker authority; the unchanged recovery-journal read is outside this new-query measurement.")

		for _, target := range []struct {
			name, queuedTenant, runningTenant string
			queued, running                   int
		}{
			{"hot", "tenant-hot", "tenant-hot", 1, 2},
			{"sparse", "tenant-1", "tenant-2", 16001, 16002},
		} {
			t.Run(target.name, func(t *testing.T) {
				queuedUser := fmt.Sprintf("user-%d", target.queued)
				runningUser := fmt.Sprintf("user-%d", target.running)
				queuedNumber, runningNumber := fmt.Sprint(target.queued), fmt.Sprint(target.running)
				queuedExport := strings.Repeat("A", 22-len(queuedNumber)) + queuedNumber
				runningExport := strings.Repeat("A", 22-len(runningNumber)) + runningNumber
				queuedKey := []any{target.queuedTenant, queuedUser, queuedExport}
				runningKey := []any{target.runningTenant, runningUser, runningExport}
				missingKey := []any{target.queuedTenant, queuedUser, strings.Repeat("Z", 22)}
				claim := "AgICAgICAgICAgICAgICAg"
				leaseUntil := time.Date(2099, 1, 1, 0, 2, 0, 0, time.UTC)
				deadline := time.Date(2099, 1, 1, 0, 10, 0, 0, time.UTC)
				claimArgs := func(key []any) []any {
					return append(append([]any(nil), key...), claim, leaseUntil, deadline)
				}
				heartbeatArgs := func(key []any) []any {
					return append(append([]any(nil), key...), leaseUntil)
				}
				for _, query := range []struct {
					name, sql, index string
					args             []any
					returned         int64
					write            bool
				}{
					{"user-hit", lockPrivacyWorkerUserSQL, "users", queuedKey[:2], 1, false},
					{"user-missing", lockPrivacyWorkerUserSQL, "users", []any{target.queuedTenant, "user-absent"}, 0, false},
					{"job-hit", lockPrivacyWorkerJobSQL, "privacy_export_jobs", queuedKey, 1, false},
					{"job-missing", lockPrivacyWorkerJobSQL, "privacy_export_jobs", missingKey, 0, false},
					{"job-wrong-tenant", lockPrivacyWorkerJobSQL, "privacy_export_jobs", []any{"tenant-absent", queuedUser, queuedExport}, 0, false},
					{"claim-matched", claimPrivacyWorkerSQL, "privacy_export_jobs", claimArgs(queuedKey), 1, true},
					{"claim-skipped-running", claimPrivacyWorkerSQL, "privacy_export_jobs", claimArgs(runningKey), 0, true},
					{"claim-missing", claimPrivacyWorkerSQL, "privacy_export_jobs", claimArgs(missingKey), 0, true},
					{"heartbeat-matched", heartbeatPrivacyWorkerSQL, "privacy_export_jobs", heartbeatArgs(runningKey), 1, true},
					{"heartbeat-skipped-queued", heartbeatPrivacyWorkerSQL, "privacy_export_jobs", heartbeatArgs(queuedKey), 0, true},
					{"heartbeat-missing", heartbeatPrivacyWorkerSQL, "privacy_export_jobs", heartbeatArgs(missingKey), 0, true},
					{"database-clock", `SELECT clock_timestamp()`, "", nil, 1, false},
				} {
					t.Run(query.name, func(t *testing.T) {
						types := make([]string, len(query.args))
						for i, arg := range query.args {
							types[i] = fmt.Sprintf("%T", arg)
						}
						description, err := conn.Prepare(ctx, "", query.sql)
						if err != nil {
							t.Fatal("describe real native parameter types", err)
						}
						t.Logf("exact SQL=%s; native binding types=%v; inferred PostgreSQL OIDs=%v; synthetic bindings=%#v", query.sql, types, description.ParamOIDs, query.args)
						for sample := 0; sample <= 3; sample++ {
							for _, explain := range []bool{false, true} {
								func() {
									tx, err := conn.Begin(ctx)
									if err != nil {
										t.Fatal("begin isolated query probe", err)
									}
									defer func() {
										cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
										defer stop()
										if err := tx.Rollback(cleanup); err != nil {
											t.Error("rollback worker query probe", err)
										}
									}()
									if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
										t.Fatal("bound query probe", err)
									}
									if explain {
										rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query.sql, query.args...)
										if err != nil {
											t.Fatal("execute exact worker query plan", err)
										}
										lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
										if err != nil {
											t.Fatal("collect executed plan", err)
										}
										plan := strings.Join(lines, "\n")
										if query.index != "" {
											pointIndex := strings.Contains(plan, "Index Scan using "+query.index+"_pkey")
											// The existing globally unique export index is also a
											// one-row path; do not force the wider composite PK.
											if query.index == "privacy_export_jobs" {
												pointIndex = pointIndex || strings.Contains(plan, "Index Scan using privacy_export_jobs_export_id_key")
											}
											if !pointIndex || !strings.Contains(plan, "Index Cond:") || strings.Contains(plan, "Seq Scan") || query.index == "privacy_export_jobs" && !strings.Contains(plan, "export_id =") {
												t.Fatal("worker query lost its existing unique point-access path", plan)
											}
										}
										if sample != 0 {
											t.Logf("sample=%d; instrumented server execution, examined work and buffers:\n%s", sample, plan)
										}
										return
									}
									started := time.Now()
									var returned int64
									if query.write {
										tag, err := tx.Exec(ctx, query.sql, query.args...)
										if err != nil {
											t.Fatal("execute conditional lease write", err)
										}
										returned = tag.RowsAffected()
									} else {
										rows, err := tx.Query(ctx, query.sql, query.args...)
										if err != nil {
											t.Fatal("execute worker point read", err)
										}
										for rows.Next() {
											if _, err := rows.Values(); err != nil {
												rows.Close()
												t.Fatal("decode native worker row", err)
											}
											returned++
										}
										if err := rows.Err(); err != nil {
											t.Fatal("consume worker point read", err)
										}
									}
									elapsed := time.Since(started)
									if returned != query.returned {
										t.Fatalf("returned/affected %d rows, want %d", returned, query.returned)
									}
									if sample != 0 {
										t.Logf("sample=%d; statement client elapsed=%s; returned/affected=%d; includes native encoding, transfer and row decoding", sample, elapsed, returned)
									}
								}()
							}
						}
					})
				}
			})
		}
		assertCorpus(t)
		verifyPrivacyWorkerObjectPlans(t, ctx, conn)
		verifyPrivacyWorkerPublicationPlans(t, ctx, conn)
		verifyPrivacyErasureAttemptPlans(t, ctx, conn)
		verifyPrivacyExportCancellationPlans(t, ctx, conn)
		t.Run("anonymization export queries", func(t *testing.T) { verifyAnonymizedExportPlans(t, ctx, conn) })
		assertCorpus(t)
		return nil
	}); err != nil {
		t.Fatal("native runner", err)
	}
}

func verifyPrivacyWorkerObjectPlans(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	const cohort = `INSERT INTO identity.privacy_export_objects(tenant_id,user_id,export_id,worker_generation,
 object_id,object_ref_digest,snapshot_digest,privacy_epoch,claim_id,created_at,status)
 SELECT tenant_id,user_id,export_id,worker_generation,
 translate(rtrim(encode(decode(lpad(to_hex(substring(user_id FROM 6)::integer),32,'0'),'hex'),'base64'),'='),'+/','-_'),
 decode(repeat('03',32),'hex'),snapshot_digest,privacy_epoch,worker_claim_id,requested_at,'staging'
 FROM identity.privacy_export_jobs WHERE status='running' AND user_id<>'user-2';
ANALYZE identity.privacy_export_objects;`
	if _, err := conn.Exec(ctx, cohort); err != nil {
		t.Fatal("populate exact object query relation", err)
	}
	var count int
	var now time.Time
	if err := conn.QueryRow(ctx, `SELECT count(*),clock_timestamp() FROM identity.privacy_export_objects`).Scan(&count, &now); err != nil || count != 9999 {
		t.Fatal("object query corpus was not retained", count, err)
	}
	readArgs := func(tenant, user, export string) []any { return []any{export, "1", tenant, user} }
	insertArgs := []any{"tenant-hot", "user-2", strings.Repeat("A", 21) + "2", "1",
		"AgICAgICAgICAgICAgICAg", make([]byte, 32), make([]byte, 32), "1", "AQEBAQEBAQEBAQEBAQEBAQ",
		now.Add(-time.Minute), now.Add(time.Minute)}
	var knownObject [16]byte
	knownObject[15] = 4
	sealArgs := append(readArgs("tenant-hot", "user-4", strings.Repeat("A", 21)+"4"),
		base64.RawURLEncoding.EncodeToString(knownObject[:]), []byte(`{}`), make([]byte, 32), int64(1024), make([]byte, 32),
		now.Add(-time.Minute), now.Add(time.Minute))
	// This fixture intentionally uses future timestamps for lease-plan tests.
	// Make just the object selected for the seal-plan write eligible.
	if _, err := conn.Exec(ctx, `UPDATE identity.privacy_export_objects SET created_at=$2 WHERE object_id=$1`,
		base64.RawURLEncoding.EncodeToString(knownObject[:]), now.Add(-time.Minute)); err != nil {
		t.Fatal("set seal-plan object creation time", err)
	}
	t.Logf("object statement plans with %d analyzed staging rows in the native 20,512-job corpus; native pgx bindings and rollback, no external I/O or production timing claim", count)
	for _, query := range []struct {
		name, sql, required string
		args                []any
		returned            int
	}{
		{"object-read-hit", readPrivacyWorkerObjectSQL, "Index Scan using privacy_export_objects_pkey", readArgs("tenant-hot", "user-4", strings.Repeat("A", 21)+"4"), 1},
		{"object-read-wrong-tenant", readPrivacyWorkerObjectSQL, "Index Scan using privacy_export_objects_pkey", readArgs("tenant-unknown", "user-4", strings.Repeat("A", 21)+"4"), 0},
		{"object-read-missing", readPrivacyWorkerObjectSQL, "Index Scan using privacy_export_objects_pkey", readArgs("tenant-hot", "user-2", strings.Repeat("A", 21)+"2"), 0},
		{"object-reserve-insert", insertPrivacyWorkerObjectSQL, "Tuples Inserted: 1", insertArgs, 1},
		{"object-seal-read", readPrivacyWorkerObjectSealSQL, "Index Scan using privacy_export_objects_pkey", sealArgs[:4], 1},
		{"object-seal-read-sparse", readPrivacyWorkerObjectSealSQL, "Index Scan using privacy_export_objects_pkey", readArgs("tenant-2", "user-16002", strings.Repeat("A", 17)+"16002"), 1},
		{"object-seal-read-missing", readPrivacyWorkerObjectSealSQL, "Index Scan using privacy_export_objects_pkey", readArgs("tenant-hot", "user-2", strings.Repeat("A", 21)+"2"), 0},
		{"object-seal-write", writePrivacyWorkerObjectSealSQL, "Index Scan using privacy_export_objects_", sealArgs, 1},
	} {
		t.Run(query.name, func(t *testing.T) {
			if query.sql == readPrivacyWorkerObjectSealSQL || query.sql == writePrivacyWorkerObjectSealSQL {
				probePrivacyWorkerSealStatement(t, ctx, conn, query.sql, query.args, query.returned)
			}
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal("open rolled-back object statement sample", err)
			}
			defer func() {
				cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
				defer done()
				if err := tx.Rollback(cleanup); err != nil {
					t.Error("rollback object statement sample", err)
				}
			}()
			rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query.sql, query.args...)
			if err != nil {
				t.Fatal("execute native object statement plan", err)
			}
			lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
			plan := strings.Join(lines, "\n")
			// PostgreSQL 18 prints actual row counts with two decimal places.
			oneUpdated := len(lines) > 0 && (strings.Contains(lines[0], "rows=1 loops=1") || strings.Contains(lines[0], "rows=1.00 loops=1"))
			if err != nil || !strings.Contains(plan, query.required) || strings.Contains(plan, "Seq Scan") ||
				query.sql == readPrivacyWorkerObjectSQL && (!strings.Contains(plan, "Index Cond:") || !strings.Contains(plan, "worker_generation")) ||
				query.sql == writePrivacyWorkerObjectSealSQL && !oneUpdated {
				t.Fatal("object query lost its exact generation-point or bounded insert plan", plan, err)
			}
			t.Logf("instrumented object execution and buffers:\n%s", plan)
		})
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_objects WHERE status='staging'`).Scan(&count); err != nil || count != 9999 {
		t.Fatal("rolled-back object plan leaked writes", count, err)
	}
}

func probePrivacyWorkerSealStatement(t *testing.T, ctx context.Context, conn *pgx.Conn, query string, args []any, want int) {
	t.Helper()
	statement, err := conn.Prepare(ctx, "", query)
	if err != nil {
		t.Fatal("describe native seal statement bindings", err)
	}
	types := make([]string, len(args))
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
	}
	t.Logf("seal SQL=%s; native binding types=%v; PostgreSQL OIDs=%v", query, types, statement.ParamOIDs)
	for sample := 0; sample <= 3; sample++ {
		func() {
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal("begin bounded seal sample", err)
			}
			defer func() {
				cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
				defer done()
				if err := tx.Rollback(cleanup); err != nil {
					t.Error("rollback seal sample", err)
				}
			}()
			started := time.Now()
			rows, err := tx.Query(ctx, query, args...)
			if err != nil {
				t.Fatal("execute native seal sample", err)
			}
			values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([]any, error) { return row.Values() })
			elapsed := time.Since(started)
			if err != nil || len(values) != want {
				t.Fatalf("seal sample returned %d rows, want %d: %v", len(values), want, err)
			}
			if sample != 0 {
				t.Logf("sample=%d; statement client elapsed=%s; returned=%d; excludes transaction setup, plan collection and rollback", sample, elapsed, len(values))
			}
		}()
	}
}
