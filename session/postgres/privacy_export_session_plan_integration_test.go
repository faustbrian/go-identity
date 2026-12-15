//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPrivacySessionExportQueryPlan(t *testing.T) {
	testPrivacySessionExportQueryPlan(t, false)
}

func testPrivacySessionExportQueryPlan(t *testing.T, partitioned bool) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()

	// LIKE retains the actual domains, collations, checks and all indexes.
	// Its omitted family/identity foreign keys do not affect this SELECT;
	// this fixture measures retained session reads, not issuance or FK work.
	if _, err := conn.Exec(ctx, `CREATE SCHEMA privacy_session_export_plan;
CREATE TABLE privacy_session_export_plan.sessions (LIKE session_store.sessions INCLUDING ALL)`); err != nil {
		t.Fatal("clone native session read storage", err)
	}
	_, record := anonymousSessionMappingFixture(t)
	payload, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal("encode native-width session template", err)
	}
	if _, err := conn.Exec(ctx, `WITH corpus AS (
 SELECT CASE WHEN g<=19900 THEN 'plan-a' ELSE 'plan-b' END AS tenant_id,
        CASE WHEN g<=19000 OR g>19900 THEN 'dense'
             ELSE 'background-'||lpad((g%100)::text,3,'0') END AS user_id,
        CASE WHEN g>19900 THEN g-19900 ELSE g END AS ordinal
 FROM generate_series(1,20000) g
 UNION ALL
 SELECT 'plan-a',user_id,g
 FROM (VALUES ('boundary',255),('sparse',3)) u(user_id,n)
 CROSS JOIN LATERAL generate_series(1,n) g
), sessions AS (
 SELECT tenant_id,user_id,ordinal,user_id||'-'||lpad(ordinal::text,6,'0') AS session_id
 FROM corpus
)
INSERT INTO privacy_session_export_plan.sessions
 (tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
SELECT tenant_id,session_id,user_id,user_id||'-family',1,1,
       CASE WHEN ordinal%2=0 THEN 'revoked' ELSE 'active' END,1,
       sha256(convert_to(tenant_id||':'||session_id,'UTF8')),
       CASE WHEN ordinal%2=0 THEN '2021-01-02T03:04:05.000000000Z'
            ELSE '2099-01-02T03:04:05.000000000Z' END,
       $1::jsonb||jsonb_build_object('TenantID',tenant_id,'SessionID',session_id,
         'UserID',user_id,'FamilyID',user_id||'-family','Version',1,'FamilyVersion',1,
         'IssuedAt','2020-01-02T03:04:05Z','LastActivityAt','2020-01-02T03:14:05Z')
FROM sessions`, pgx.QueryExecModeExec, string(payload)); err != nil {
		t.Fatal("seed retained native-width sessions with tenant and subject skew", err)
	}
	if _, err := conn.Exec(ctx, `ANALYZE privacy_session_export_plan.sessions`); err != nil {
		t.Fatal("analyze representative retained session distribution", err)
	}
	var total, dense, boundary, sparse, foreign, revoked, expired int
	var averageRowBytes float64
	if err := conn.QueryRow(ctx, `SELECT count(*),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='dense'),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='boundary'),
 count(*) FILTER (WHERE tenant_id='plan-a' AND user_id='sparse'),
 count(*) FILTER (WHERE tenant_id='plan-b' AND user_id='dense'),
 count(*) FILTER (WHERE state='revoked'),
 count(*) FILTER (WHERE expires_at::timestamptz<now()),avg(pg_column_size(s))
 FROM privacy_session_export_plan.sessions s`).Scan(&total, &dense, &boundary, &sparse, &foreign, &revoked, &expired, &averageRowBytes); err != nil || total != 20258 || dense != 19000 || boundary != 255 || sparse != 3 || foreign != 100 || revoked != 10128 || expired != 10128 {
		t.Fatal("wrong retained session distribution", total, dense, boundary, sparse, foreign, revoked, expired, err)
	}
	var engine, columns, indexes string
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(a.attname||' '||format_type(a.atttypid,a.atttypmod)||
   CASE WHEN a.attcollation=0 THEN '' ELSE ' COLLATE '||a.attcollation::regcollation::text END,
   E'\n' ORDER BY a.attnum)
  FROM pg_attribute a WHERE a.attrelid='privacy_session_export_plan.sessions'::regclass
   AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT string_agg(pg_get_indexdef(i.indexrelid)||' valid='||i.indisvalid::text||
   ' ready='||i.indisready::text,E'\n' ORDER BY i.indexrelid)
  FROM pg_index i WHERE i.indrelid='privacy_session_export_plan.sessions'::regclass)`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal("inspect measured engine, native column types and indexes", err)
	}
	t.Logf("engine=%s; synthetic sessions=%d dense=%d boundary=%d sparse=%d foreign_same_subject=%d background_users=100 background_sessions=900 revoked=%d expired=%d average_row_bytes=%.1f; columns:\n%s\nindexes:\n%s", engine, total, dense, boundary, sparse, foreign, revoked, expired, averageRowBytes, columns, indexes)
	if partitioned {
		t.Log("paired projection adds only the fifth exact-kind scalar to the existing complete subject SELECT; the legacy aggregate has four columns. Both use fixed Work binary OIDs text/text/int4 and the same scope/order/limit. No new index or write is added.")
	}
	t.Log("measures one incremental primary SELECT. The contributor also reads a tracked lifecycle position and stages nonempty data; those statements, row encoding, coordinator work, pool acquisition and complete contributor latency are excluded. Normal planner, no forced access path; one discarded warmup and five warmed client/EXPLAIN samples with fresh statistics. This synthetic native-width corpus does not establish cold-cache, concurrent-load, churn, production distribution or complete-operation performance.")

	query := privacySessionExportSQL(pgx.Identifier{"privacy_session_export_plan"}.Sanitize())
	if partitioned {
		query = partitionedPrivacySessionExportSQL(pgx.Identifier{"privacy_session_export_plan"}.Sanitize())
	}
	for _, test := range []struct {
		name, tenant, user string
		want               int
	}{
		{"dense-overflow-sentinel", "plan-a", "dense", privacySessionExportMaxRows + 1},
		{"exact-export-cap", "plan-a", "boundary", privacySessionExportMaxRows},
		{"sparse-retained-states", "plan-a", "sparse", 3},
		{"same-subject-foreign-tenant", "plan-b", "dense", 100},
		{"missing-subject", "plan-a", "absent", 0},
		{"missing-tenant", "absent", "dense", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			bindings := []any{test.tenant, test.user, int32(privacySessionExportMaxRows + 1)}
			t.Logf("SQL=%s; native_go_types=[%T %T %T]; synthetic_bindings=[tenant=%s user=%s limit=%d]; expected_returned=%d", query, bindings[0], bindings[1], bindings[2], test.tenant, test.user, bindings[2], test.want)
			for sample := 0; sample <= 5; sample++ {
				tx, err := conn.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer func() {
						cleanup, stop := context.WithTimeout(context.Background(), time.Second)
						defer stop()
						if err := tx.Rollback(cleanup); err != nil {
							t.Error("rollback bounded session export sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows, err := accountSetWorkPlanQuery(ctx, tx, query, bindings...)
					if err != nil {
						t.Fatal("execute exact session export SQL", err)
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (privacySessionExportRow, error) {
						var selected privacySessionExportRow
						var err error
						if partitioned {
							var kind string
							err = row.Scan(&selected.id, &selected.issuedAt, &selected.expiresAt, &selected.lastActivityAt, &kind)
							if err == nil && kind != "2" {
								t.Fatal("native anonymous kind changed in projection")
							}
						} else {
							err = row.Scan(&selected.id, &selected.issuedAt, &selected.expiresAt, &selected.lastActivityAt)
						}
						return selected, err
					})
					clientQuery := time.Since(started)
					if err != nil || len(selected) != test.want {
						t.Fatal("incorrect retained partition cardinality", len(selected), test.want, err)
					}
					for i, row := range selected {
						wantExpiry := "2099-01-02T03:04:05.000000000Z"
						if (i+1)%2 == 0 {
							wantExpiry = "2021-01-02T03:04:05.000000000Z"
						}
						want := privacySessionExportRow{
							id: fmt.Sprintf("%s-%06d", test.user, i+1), issuedAt: "2020-01-02T03:04:05Z",
							expiresAt: wantExpiry, lastActivityAt: "2020-01-02T03:14:05Z",
						}
						if row != want {
							t.Fatalf("projection/order row=%d got=%+v want=%+v", i, row, want)
						}
					}
					started = time.Now()
					explained, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, bindings...)
					if err != nil {
						t.Fatal("measure exact export SQL with native Work bindings", err)
					}
					encoded, err := pgx.CollectExactlyOneRow(explained, func(row pgx.CollectableRow) ([]byte, error) {
						var wire []byte
						err := row.Scan(&wire)
						return wire, err
					})
					if err != nil {
						t.Fatal("read the exact session export plan", err)
					}
					clientExplain := time.Since(started)
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						PlanningTime  float64 `json:"Planning Time"`
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode session export plan", err)
					}
					plan := plans[0]
					if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(test.want) {
						t.Fatalf("instrumented query returned another cardinality: %s", encoded)
					}
					var scopedIndex, sessionScan bool
					var examined float64
					var inspect func(adminRevokePairQueryPlan)
					inspect = func(node adminRevokePairQueryPlan) {
						if strings.Contains(node.NodeType, "Sort") {
							t.Errorf("ordered export required a sort: %s", encoded)
						}
						if node.Relation == "sessions" && strings.Contains(node.NodeType, "Scan") {
							sessionScan = true
							work := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
							examined += work
							if strings.Contains(node.NodeType, "Seq Scan") || work > float64(test.want) {
								t.Errorf("export scanned outside the bounded partition: type=%s examined=%g returned=%d", node.NodeType, work, test.want)
							}
							if node.Index != "" && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "user_id") {
								scopedIndex = true
							}
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plan.Plan)
					if !scopedIndex || !sessionScan {
						t.Errorf("missing indexed access constrained by both tenant and subject: %s", encoded)
					}
					if sample != 0 {
						t.Logf("warm_sample=%d returned=%d examined_session_rows=%g planning_ms=%g execution_ms=%g client_query=%s client_explain=%s root_shared_hit=%g root_shared_read=%g; buffers are inclusive and counted only at root", sample, len(selected), examined, plan.PlanningTime, plan.ExecutionTime, clientQuery, clientExplain, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks)
						t.Logf("warm_sample=%d exact_json_plan=%s", sample, encoded)
					}
				}()
			}
		})
	}
}
