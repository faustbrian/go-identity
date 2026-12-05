//go:build integration

package postgres

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestAnonymizedSessionCacheTargetPageQueryPlanAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	history, err := (UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 190}).Load(ctx)
	if err != nil || len(history) != 1 {
		t.Fatal("load native retained-issuance subject index", err)
	}
	if _, err := pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install concurrent retained-issuance index outside a transaction", err)
	}
	// These native checked rows model retained issuance shape after payload
	// removal, not authenticated receipts or permission to invalidate a cache.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,user_id,'active',1 FROM
 (VALUES ('cache-target-plan-a'),('cache-target-plan-b')) tenants(tenant)
 CROSS JOIN (VALUES ('dense'),('sparse'),('neighbor')) users(user_id);
 INSERT INTO session_store.session_issuances
 (tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest)
 SELECT CASE WHEN g<=49900 THEN 'cache-target-plan-a' ELSE 'cache-target-plan-b' END,
 decode(lpad(to_hex(g),32,'0'),'hex'),'identity.session.issue',
 CASE WHEN g<=48000 OR g>49900 THEN 'dense' WHEN g<=48003 THEN 'sparse' ELSE 'neighbor' END,
 'cache-session-'||lpad(g::text,6,'0'),'cache-family-'||g::text,
 sha256(convert_to('binding-'||g::text,'UTF8')),sha256(convert_to('record-'||g::text,'UTF8'))
 FROM generate_series(1,50000) g;
 ANALYZE session_store.session_issuances`); err != nil {
		t.Fatal("populate analyzed dense, sparse and foreign retained issuances", err)
	}
	var engine, columns, indexes string
	var total, dense, sparse, neighbor, foreign, live int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='session_store' AND table_name='session_issuances'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='session_store' AND tablename='session_issuances'),count(*),
 count(*) FILTER(WHERE tenant_id='cache-target-plan-a' AND user_id='dense'),
 count(*) FILTER(WHERE tenant_id='cache-target-plan-a' AND user_id='sparse'),
 count(*) FILTER(WHERE tenant_id='cache-target-plan-a' AND user_id='neighbor'),
 count(*) FILTER(WHERE tenant_id='cache-target-plan-b' AND user_id='dense'),
 (SELECT count(*) FROM session_store.sessions)
 FROM session_store.session_issuances`).Scan(&engine, &columns, &indexes, &total, &dense, &sparse, &neighbor, &foreign, &live); err != nil ||
		total != 50000 || dense != 48000 || sparse != 3 || neighbor != 1897 || foreign != 100 || live != 0 {
		t.Fatal("unexpected native retained-issuance corpus", total, dense, sparse, neighbor, foreign, live, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; retained_issuances=%d dense_subject=%d sparse_subject=%d unrelated_subject=%d same_subject_foreign_tenant=%d live_sessions=%d", engine, columns, indexes, total, dense, sparse, neighbor, foreign, live)
	t.Log("New page selector has no predecessor. Exact production SQL with native binary string/string/string/int32 bindings, unforced planner, one discarded warmup and three warm serial EXPLAIN samples per page. Each read-only transaction rolls back. Setup and pool acquisition excluded; client timing includes EXPLAIN encoding/transfer. This measures retained-session ID pagination only, not lifecycle admission, complete reader latency, cache invalidation, Valkey, receipt verification, cold cache, contention or production throughput.")
	query := sessionCacheTargetPageSQL("session_store")
	for _, test := range []struct {
		name, tenant, user, after string
		lookahead                 int32
		first, count              int
	}{
		{"dense-one-lookahead", "cache-target-plan-a", "dense", "", 2, 1, 2},
		{"dense-maximum-lookahead", "cache-target-plan-a", "dense", "", 33, 1, 33},
		{"dense-later-cursor", "cache-target-plan-a", "dense", "cache-session-042000", 33, 42001, 33},
		{"dense-final-page", "cache-target-plan-a", "dense", "cache-session-047980", 33, 47981, 20},
		{"dense-after-end", "cache-target-plan-a", "dense", "cache-session-048000", 33, 0, 0},
		{"sparse-hit", "cache-target-plan-a", "sparse", "", 33, 48001, 3},
		{"sparse-cursor-hit", "cache-target-plan-a", "sparse", "cache-session-048001", 33, 48002, 2},
		{"sparse-cursor-absent", "cache-target-plan-a", "sparse", "cache-session-048003", 33, 0, 0},
		{"same-subject-other-tenant", "cache-target-plan-b", "dense", "", 33, 49901, 33},
		{"unrelated-subject", "cache-target-plan-a", "neighbor", "", 33, 48004, 33},
		{"missing-user", "cache-target-plan-a", "absent", "", 33, 0, 0},
		{"missing-tenant", "cache-target-plan-absent", "dense", "", 33, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.user, test.after, test.lookahead}
			t.Logf("exact SQL=%s; native Go bindings=string,string,string,int32; OIDs=25,25,25,23; binary format=1; page lookahead=%d", query, test.lookahead)
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback retained-session page plan sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...)
					if err != nil {
						t.Fatal("measure exact retained-session page", err)
					}
					var encoded []byte
					err = readSessionAdmission(rows, &encoded)
					rows.Close()
					elapsed := time.Since(started)
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err != nil || json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 {
						t.Fatal("decode retained-session page plan", err)
					}
					plan := plans[0].Plan
					// This tenant is proven absent by the complete seeded corpus.
					// Its empty tenant/session index range and zero-row sort are
					// harmless; a missing user in the dense tenant still requires
					// the subject index rather than filtering neighboring history.
					missingTenant := test.name == "missing-tenant"
					var scans int
					var inspect func(adminRevokePairQueryPlan)
					inspect = func(node adminRevokePairQueryPlan) {
						emptyTenantSort := missingTenant && node.NodeType == "Sort" && node.ActualRows == 0 && node.ActualLoops == 1
						if (strings.Contains(node.NodeType, "Sort") && !emptyTenantSort) || strings.Contains(node.NodeType, "Seq Scan") || strings.Contains(node.NodeType, "Bitmap") {
							t.Fatalf("retained-session page broadened beyond ordered subject lookup: %s", encoded)
						}
						if node.Relation == "session_issuances" {
							scans++
							examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
							subjectIndex := node.Index == "session_issuances_subject_order" && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "user_id") && strings.Contains(node.IndexCondition, "session_id")
							emptyTenantIndex := missingTenant && node.Index == "session_issuances_tenant_id_session_id_key" && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "session_id") && examined == 0
							if (!subjectIndex && !emptyTenantIndex) || node.ActualLoops != 1 || examined != float64(test.count) {
								t.Fatalf("retained-session page lost exact cursor bounds: %s", encoded)
							}
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plan)
					if scans != 1 || plan.ActualRows*plan.ActualLoops != float64(test.count) || plan.SharedHitBlocks+plan.SharedReadBlocks > 64 {
						t.Fatalf("retained-session page exceeded bounded lookahead work: %s", encoded)
					}
					rows, err = accountSetWorkPlanQuery(ctx, tx, query, args...)
					if err != nil {
						t.Fatal("read exact retained-session page", err)
					}
					ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
					if err != nil || len(ids) != test.count {
						t.Fatal("retained-session page result size changed", len(ids), err)
					}
					for i, id := range ids {
						if id != fmt.Sprintf("cache-session-%06d", test.first+i) {
							t.Fatal("retained-session page returned a wrong tenant, subject or cursor position")
						}
					}
					if sample > 0 {
						t.Logf("warm_sample=%d returned=%d server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g", sample, len(ids), plans[0].ExecutionTime, elapsed, plan.SharedHitBlocks, plan.SharedReadBlocks)
					}
				}()
			}
		})
	}
	t.Run("index-readiness", func(t *testing.T) {
		tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := rollbackSessionPlanSample(tx); err != nil {
				t.Error("rollback retained-session readiness sample", err)
			}
		}()
		args := []any{pgx.Identifier{"session_store", "session_issuances_subject_order"}.Sanitize(), pgx.Identifier{"session_store", "session_issuances"}.Sanitize()}
		plan := explainSSOPreAuthPointSample(t, ctx, tx, sessionCacheTargetIndexReadySQL, args, 1)
		if plan.ActualRows*plan.ActualLoops != 1 {
			t.Fatal("physical readiness did not return one scalar")
		}
		if err := requireSessionCacheTargetStorage(ctx, tx, "session_store"); err != nil {
			t.Fatal("real concurrent subject index failed readiness", err)
		}
	})
}
