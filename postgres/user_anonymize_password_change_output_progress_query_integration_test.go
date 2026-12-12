//go:build integration

package postgres

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizePasswordChangeOutputProgressQueriesAtScale(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	scope, selection := passwordChangeOutputProgressFixture(t, ctx, pool, 6000)
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.users; ANALYZE identity.commands;
 ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var consumers, cascades int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name='user_anonymize_consumers'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename='user_anonymize_consumers'),
 (SELECT count(*) FROM identity.user_anonymize_consumers),(SELECT count(*) FROM identity.user_anonymize_cascades)`).Scan(&engine, &columns, &indexes, &consumers, &cascades); err != nil || consumers != 168000 || cascades != 6000 {
		t.Fatal("unexpected representative enrolled-consumer corpus", err)
	}
	t.Logf("engine=%s columns=%s indexes=%s consumers=%d cascades=%d; dense_tenant_cascades=5941 sparse_tenant_cascades=59; new point queries use existing exact-scope indexes, no new index or origin scan", engine, columns, indexes, consumers, cascades)
	t.Log("New query incremental cost, no predecessor. Native typed bindings, normal access paths under custom/generic parameter plans; one discarded warmup and three warm samples, rollback-isolated mutating EXPLAIN. Samples exclude setup/pool acquisition, cold cache, commit/durability and production load. Native page/outcome correctness is covered separately; these point-query measurements do not certify whole Password cleanup.")
	t.Log("An exact tenant/cascade/generation ordinal-index prefix may inspect the entire enrolled manifest. userAnonymizeCascadeSQL enforces ordinal BETWEEN 0 AND 27 plus UNIQUE(tenant_id,cascade_id,generation,ordinal), so even direct concurrent inserts cannot grow a scope beyond 28 rows; no application-only enrollment assumption is used.")
	first, err := passwordChangeOutputProgressCursor(passwordChangeOutputProgressCommand(t, 0x68))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, tc := range []struct {
			name, tenant, cascade string
			contract              uint32
			matched               bool
		}{
			{"dense-hit", "progress-dense", "000000000000000000001A", selection.Contract.Version, true},
			{"sparse-hit", "progress-sparse", "000000000000000006000A", selection.Contract.Version, true},
			{"absent-tenant", "progress-absent", "000000000000000000001A", selection.Contract.Version, false},
			{"wrong-contract", "progress-dense", "000000000000000000001A", selection.Contract.Version + 1, false},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				queries := []struct {
					name, sql string
					args      []any
				}{
					{"lock", lockUserAnonymizePasswordChangeOutputProgressSQL, []any{tc.tenant, tc.cascade, "1", tc.contract, selection.Contract.Fingerprint[:]}},
					{"cas", advanceUserAnonymizePasswordChangeOutputProgressSQL, []any{tc.tenant, tc.cascade, "1", []byte{}, first, false, tc.contract, selection.Contract.Fingerprint[:]}},
				}
				for _, query := range queries {
					for sample := range 4 {
						func() {
							tx, err := pool.Raw().Begin(ctx)
							if err != nil {
								t.Fatal(err)
							}
							defer func() {
								if err := tx.Rollback(ctx); err != nil {
									t.Error(err)
								}
							}()
							if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode="+mode+`; SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
								t.Fatal(err)
							}
							statement, err := tx.Conn().Prepare(ctx, "", query.sql)
							if err != nil || len(statement.ParamOIDs) != len(query.args) {
								t.Fatal("prepare exact production progress statement", err)
							}
							codecs := pgtype.NewMap()
							bindingTypes := make([]string, len(query.args))
							for i, arg := range query.args {
								bindingTypes[i] = fmt.Sprintf("%T", arg)
								if _, err := codecs.Encode(statement.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
									t.Fatal("encode actual production binding", i, err)
								}
							}
							started := time.Now()
							var raw []byte
							if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query.sql, query.args...).Scan(&raw); err != nil {
								t.Fatal("measure exact point statement", err)
							}
							elapsed := time.Since(started)
							var plans []struct {
								Plan      scimStandaloneMappingPlanNode
								Execution float64 `json:"Execution Time"`
							}
							if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
								t.Fatal("decode progress point plan", err)
							}
							want := 0.0
							if tc.matched {
								want = 1
							}
							if plans[0].Plan.ActualRows != want {
								t.Fatal("point query returned incorrect row count", plans[0].Plan.ActualRows, want)
							}
							assertPasswordChangeOutputProgressPointPlan(t, plans[0].Plan)
							if sample == 1 {
								t.Logf("actual scoped point access path=%s", raw)
							}
							if sample != 0 {
								t.Logf("sample=%d query=%s SQL=%s typed_bindings=%v native_OIDs=%v server_ms=%g client_explain=%s root_shared_hits=%g root_shared_reads=%g", sample, query.name, query.sql, bindingTypes, statement.ParamOIDs, plans[0].Execution, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
							}
						}()
					}
				}
			})
		}
	}
	for sample := range 4 {
		func() {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			started := time.Now()
			work, err := LockUserAnonymizePasswordChangeOutputProgress(ctx, tx, scope, selection)
			if err != nil {
				t.Fatal("measure real admitted point operation", err)
			}
			if _, err := work.Advance(ctx, "", passwordChangeOutputProgressCommand(t, 0x68), false); err != nil {
				t.Fatal("measure real admitted CAS", err)
			}
			if sample != 0 {
				t.Logf("warm_sample=%d admitted_lock_and_advance_client=%s; five SQL point operations (existing user/cascade/admission, progress lock and CAS), no origin/output work or commit measured", sample, time.Since(started))
			}
		}()
	}
}

func assertPasswordChangeOutputProgressPointPlan(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	found := false
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			found = true
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			keyed := strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "cascade_id") && strings.Contains(node.IndexCond, "generation")
			// The alternate ordinal UNIQUE index has this exact three-column
			// prefix. userAnonymizeCascadeSQL's ordinal CHECK (0..27), NOT NULL
			// and scope+ordinal uniqueness bound it to 28 rows under every writer.
			maximumExamined := 28.0
			if strings.Contains(node.IndexCond, "consumer_id") {
				maximumExamined = 1
			}
			if node.Relation != "user_anonymize_consumers" || !indexed || !keyed || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > maximumExamined {
				t.Errorf("consumer progress escaped its bounded exact enrolled scope: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !found || root.SharedHits+root.SharedReads > 64 {
		t.Error("consumer progress did not remain a bounded enrolled-row point operation")
	}
}
