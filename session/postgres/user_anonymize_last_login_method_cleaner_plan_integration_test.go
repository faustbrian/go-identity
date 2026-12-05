//go:build integration

package postgres

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAnonymizedLastLoginMethodQueriesAtScale(t *testing.T) {
	ctx, pool, repository := lastLoginMethodReadDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `WITH parents AS (
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN g<=11800 THEN 'plan-dense' ELSE 'plan-sparse' END,'plan-user-'||g::text,'active',1
 FROM generate_series(1,12000) g
 UNION ALL SELECT 'plan-foreign','plan-user-1','active',1 RETURNING tenant_id,user_id
)
 INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
 SELECT tenant_id,user_id,'namespace-'||lpad(n::text,3,'0'),'notice-v1','2026-01-01T10:00:00.000000000Z'
 FROM parents CROSS JOIN LATERAL generate_series(1,CASE WHEN tenant_id='plan-dense' AND user_id='plan-user-1' THEN 80 ELSE 3 END) n;
 ANALYZE session_store.last_login_methods`); err != nil {
		t.Fatal("populate native skewed last-method corpus", err)
	}
	var engine, columns, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
  FROM information_schema.columns WHERE table_schema='session_store' AND table_name='last_login_methods'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='session_store' AND tablename='last_login_methods')`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; rows=36080, dense tenant=11800 subjects, dense subject=80 namespaces, sparse tenant=200 subjects; exact builders, native binary text OID25/int32 OID23 bindings, unforced planner", engine, columns, indexes)
	t.Log("One discarded warmup and three warm samples, each in a fresh rolled-back transaction. New queries have no predecessor. Sweep adds one <=33-row lookahead and <=32 point deletes; measurements exclude setup, verification, admission, commit, concurrency, cold-cache and production-scale claims. Client time includes EXPLAIN encoding/transfer; rollback churn is synthetic.")
	for _, tc := range []struct {
		name, tenant, user, namespace string
		lookahead                     int32
		matched                       int
	}{
		{"dense-one", "plan-dense", "plan-user-1", "", 1, 1},
		{"dense-cap", "plan-dense", "plan-user-1", "", 32, 32},
		{"dense-lookahead", "plan-dense", "plan-user-1", "", 33, 33},
		{"sparse", "plan-sparse", "plan-user-11901", "", 33, 3},
		{"missing-user", "plan-dense", "missing", "", 33, 0},
		{"missing-tenant", "missing", "plan-user-1", "", 33, 0},
		{"delete-dense", "plan-dense", "plan-user-1", "namespace-001", 0, 1},
		{"delete-sparse", "plan-sparse", "plan-user-11901", "namespace-001", 0, 1},
		{"delete-missing-namespace", "plan-dense", "plan-user-1", "missing", 0, 0},
		{"delete-missing-user", "plan-dense", "missing", "namespace-001", 0, 0},
		{"delete-missing-tenant", "missing", "plan-user-1", "namespace-001", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query, args := lastLoginMethodSweepCandidatesSQL(repository.schema), []any{tc.tenant, tc.user, tc.lookahead}
			if tc.namespace != "" {
				query, args = lastLoginMethodSweepDeleteSQL(repository.schema), []any{tc.tenant, tc.user, tc.namespace}
			}
			t.Logf("exact SQL=%s; bindings=%v", query, args)
			for sample := 0; sample <= 3; sample++ {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := tx.Rollback(ctx); err != nil {
							t.Error("rollback plan sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...)
					if err != nil {
						t.Fatal(err)
					}
					var raw []byte
					err = readSessionAdmission(rows, &raw)
					rows.Close()
					elapsed := time.Since(started)
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err != nil || json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
						t.Fatal("read native plan", err, string(raw))
					}
					var scans int
					var inspect func(adminRevokePairQueryPlan)
					inspect = func(node adminRevokePairQueryPlan) {
						if strings.Contains(node.NodeType, "Sort") || strings.Contains(node.NodeType, "Seq Scan") || strings.Contains(node.NodeType, "Bitmap") {
							t.Fatalf("broad scan or sort: %s", raw)
						}
						if node.Relation == "last_login_methods" && strings.Contains(node.NodeType, "Scan") {
							scans++
							examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
							exactScope := strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "user_id")
							exactNamespace := tc.namespace == "" || strings.Contains(node.IndexCondition, "namespace")
							if node.Index != "last_login_methods_pkey" || !exactScope || !exactNamespace || examined != float64(tc.matched) {
								t.Fatalf("wrong primary-key conditions or examined rows: %s", raw)
							}
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plans[0].Plan)
					if scans != 1 || (tc.namespace == "" && plans[0].Plan.ActualRows != float64(tc.matched)) {
						t.Fatalf("wrong candidate result or scan count: %s", raw)
					}
					if tc.namespace != "" {
						var total, remaining int
						if err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3) FROM session_store.last_login_methods`, tc.tenant, tc.user, tc.namespace).Scan(&total, &remaining); err != nil || total != 36080-tc.matched || remaining != 0 {
							t.Fatal("point delete changed the wrong native rows", total, remaining, err)
						}
					}
					if sample > 0 {
						t.Logf("warm_sample=%d matched=%d server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g root_dirtied=%g root_written=%g", sample, tc.matched, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHitBlocks, plans[0].Plan.SharedReadBlocks, plans[0].Plan.SharedDirtiedBlocks, plans[0].Plan.SharedWrittenBlocks)
					}
				}()
			}
		})
	}
}
