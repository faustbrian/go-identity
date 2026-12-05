//go:build integration

package postgres

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestAnonymizedSessionUpdateSnapshotQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymizedSessionPayloadDatabase(t)
	installDisposedUpdateRecoveryHistory(t, ctx, pool)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES
 ('update-plan-a','dense','active',1),('update-plan-a','sparse','active',1),('update-plan-b','dense','active',1)`); err != nil {
		t.Fatal("seed synthetic update history owners", err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, "update-plan-a", "dense", cascade)
	_, record := anonymousSessionMappingFixture(t)
	payload, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),CASE WHEN g<=49000 THEN 'update-plan-a' ELSE 'update-plan-b' END,
 'identity.session.update',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,50000) g RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims`); err != nil {
		t.Fatal("seed 50,000 native update command parents", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_updates
 (tenant_id,command_id,purpose,user_id,session_id,family_id,before_version,after_version,
 binding_digest,source_digest,successor_digest,label_digest,intent_digest,source_record,successor_record,disposal_cascade_id,disposal_generation)
 SELECT CASE WHEN g<=49000 THEN 'update-plan-a' ELSE 'update-plan-b' END,
 decode(lpad(to_hex(g),32,'0'),'hex'),'identity.session.update',
 CASE WHEN g BETWEEN 48901 AND 48903 THEN 'sparse' ELSE 'dense' END,'update-session-'||g::text,'family',1,2,
 decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',32),'hex'),
 CASE WHEN g<=30000 OR g BETWEEN 48904 AND 49000 THEN NULL ELSE $1::jsonb END,
 CASE WHEN g<=30000 OR g BETWEEN 48904 AND 49000 THEN NULL ELSE $1::jsonb||jsonb_build_object('Version',2) END,
 CASE WHEN g<=30000 OR g BETWEEN 48904 AND 49000 THEN $2::text END,
 CASE WHEN g<=30000 OR g BETWEEN 48904 AND 49000 THEN 1 END
 FROM generate_series(1,50000) g`, pgx.QueryExecModeExec, string(payload), string(cascade)); err != nil {
		t.Fatal("seed native-width skewed intact and disposed update history", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE session_store.session_updates`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var subjectIndexBytes, allIndexBytes, heapBytes int64
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
  FROM information_schema.columns WHERE table_schema='session_store' AND table_name='session_updates'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='session_store' AND tablename='session_updates'),
 pg_relation_size('session_store.session_updates_subject_order'),pg_indexes_size('session_store.session_updates'),
 pg_relation_size('session_store.session_updates')`).Scan(&engine, &columns, &indexes, &subjectIndexBytes, &allIndexBytes, &heapBytes); err != nil {
		t.Fatal("inspect real engine, native column types, installed indexes and storage", err)
	}
	assertCorpus := func(t *testing.T) {
		t.Helper()
		var total, dense, sparse, foreign, disposed int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*),
 count(*) FILTER(WHERE tenant_id='update-plan-a' AND user_id='dense' AND source_record IS NOT NULL),
 count(*) FILTER(WHERE tenant_id='update-plan-a' AND user_id='sparse' AND source_record IS NOT NULL),
 count(*) FILTER(WHERE tenant_id='update-plan-b' AND user_id='dense' AND source_record IS NOT NULL),
 count(*) FILTER(WHERE source_record IS NULL AND successor_record IS NULL)
 FROM session_store.session_updates`).Scan(&total, &dense, &sparse, &foreign, &disposed); err != nil || total != 50000 || dense != 18900 || sparse != 3 || foreign != 1000 || disposed != 30097 {
			t.Fatal("synthetic update corpus or rollback changed", total, dense, sparse, foreign, disposed, err)
		}
	}
	assertCorpus(t)
	t.Logf("engine=%s; updates=50000 dense_intact=18900 sparse_intact=3 foreign_same_subject_intact=1000 disposed=30097; subject_index_bytes=%d all_indexes_bytes=%d heap_bytes=%d; columns=%s; indexes:\n%s", engine, subjectIndexBytes, allIndexBytes, heapBytes, columns, indexes)
	t.Log("Exact native candidate and point-disposal SQL builders and binary bindings; unforced planner, analyzed synthetic corpus, one discarded warmup and three warm EXPLAIN samples per case. New queries have no predecessor. Setup and verification excluded; client time includes EXPLAIN, encoding and transfer. Each candidate-lock and point-mutation transaction rolls back; rolled-back mutations leave synthetic dead tuples. No complete cleaner, admission, commit/durability, cold-cache, contention, production-scale distribution, churn-equilibrium or throughput claim. Index bytes describe this corpus, not projected build, WAL or maintenance cost.")

	candidateSQL := updateSnapshotSweepCandidatesSQL("session_store")
	for _, test := range []struct {
		name, tenant, user     string
		limit, returned, first int
	}{
		{"dense-one", "update-plan-a", "dense", 1, 1, 30001},
		{"dense-at-cap", "update-plan-a", "dense", 32, 32, 30001},
		{"dense-lookahead", "update-plan-a", "dense", 33, 33, 30001},
		{"sparse-at-cap", "update-plan-a", "sparse", 3, 3, 48901},
		{"sparse-under-cap", "update-plan-a", "sparse", 32, 3, 48901},
		{"foreign-same-subject", "update-plan-b", "dense", 33, 33, 49001},
		{"missing-subject", "update-plan-a", "absent", 33, 0, 0},
		{"missing-tenant", "update-plan-missing", "dense", 33, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.user, int32(test.limit)}
			t.Logf("exact candidate SQL=%s; native values=%v types=string/string/int32 binary OID25/OID25/OID23", candidateSQL, args)
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback update candidate sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+candidateSQL, args...)
					if err != nil {
						t.Fatal("explain exact update candidate query", err)
					}
					var encoded []byte
					err = readSessionAdmission(rows, &encoded)
					rows.Close()
					elapsed := time.Since(started)
					if err != nil {
						t.Fatal("read update candidate plan", err)
					}
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						PlanningTime  float64 `json:"Planning Time"`
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode update candidate plan", err)
					}
					plan := plans[0]
					assertAccountSetWorkPointPlan(t, plan.Plan, "session_updates", "user_id", test.limit)
					assertUpdateSnapshotSubjectOrderPlan(t, plan.Plan)
					if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(test.returned) || plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 256 {
						t.Fatalf("candidate query exceeded bounded row/buffer work: %s", encoded)
					}
					rows, err = accountSetWorkPlanQuery(ctx, tx, candidateSQL, args...)
					if err != nil {
						t.Fatal("read exact bounded update candidates", err)
					}
					type candidate struct {
						command                []byte
						session, before, after string
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate, error) {
						var out candidate
						err := row.Scan(&out.command, &out.session, &out.before, &out.after)
						return out, err
					})
					if err != nil || len(selected) != test.returned {
						t.Fatal("candidate cardinality changed", len(selected), test.returned, err)
					}
					for i, got := range selected {
						ordinal := test.first + i
						command := make([]byte, 16)
						binary.BigEndian.PutUint64(command[8:], uint64(ordinal))
						if !bytes.Equal(got.command, command) || got.session != fmt.Sprintf("update-session-%d", ordinal) || got.before != "1" || got.after != "2" {
							t.Fatalf("candidate %d changed ordered command/session/version identity: %+v", i, got)
						}
					}
					if sample > 0 {
						t.Logf("warm_sample=%d planning_ms=%g execution_ms=%g client_explain=%s returned=%g root_shared_hit=%g root_shared_read=%g", sample, plan.PlanningTime, plan.ExecutionTime, elapsed, plan.Plan.ActualRows*plan.Plan.ActualLoops, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks)
					}
				}()
			}
		})
	}
	disposeSQL := updateSnapshotSweepDisposeSQL("session_store")
	for _, test := range []struct {
		name, tenant, user string
		ordinal            uint64
		matched            int
	}{
		{"dispose-intact", "update-plan-a", "dense", 30001, 1},
		{"dispose-already-disposed", "update-plan-a", "dense", 1, 0},
		{"dispose-wrong-subject", "update-plan-a", "sparse", 30001, 0},
		{"dispose-wrong-tenant", "update-plan-b", "dense", 30001, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			command := make([]byte, 16)
			binary.BigEndian.PutUint64(command[8:], test.ordinal)
			args := []any{test.tenant, test.user, command, string(cascade), "2"}
			t.Logf("exact disposal SQL=%s; native values=%v types=string/string/[]byte/string/string binary OID25/OID25/OID17/OID25/OID25", disposeSQL, args)
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback update disposal sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					const retainedMetadata = `to_jsonb(u)-'source_record'-'successor_record'-'disposal_cascade_id'-'disposal_generation'`
					var before, metadata string
					if err := tx.QueryRow(ctx, `SELECT to_jsonb(u)::text,(`+retainedMetadata+`)::text
 FROM session_store.session_updates u WHERE tenant_id='update-plan-a' AND command_id=$1`, command).Scan(&before, &metadata); err != nil {
						t.Fatal("snapshot exact synthetic disposal target", err)
					}
					started := time.Now()
					rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+disposeSQL, args...)
					if err != nil {
						t.Fatal("explain exact point disposal", err)
					}
					var encoded []byte
					err = readSessionAdmission(rows, &encoded)
					rows.Close()
					elapsed := time.Since(started)
					if err != nil {
						t.Fatal("read point disposal plan", err)
					}
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						PlanningTime  float64 `json:"Planning Time"`
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode point disposal plan", err)
					}
					plan := plans[0]
					assertAccountSetWorkPointPlan(t, plan.Plan, "session_updates", "command_id", 1)
					assertUpdateSnapshotDisposalPointPlan(t, plan.Plan, test.matched)
					if plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 128 {
						t.Fatalf("point disposal exceeded bounded buffer work: %s", encoded)
					}
					var valid bool
					if test.matched == 1 {
						err = tx.QueryRow(ctx, `SELECT source_record IS NULL AND successor_record IS NULL
 AND disposal_cascade_id=$2 AND disposal_generation=2 AND (`+retainedMetadata+`)=$3::jsonb
 FROM session_store.session_updates u WHERE tenant_id='update-plan-a' AND command_id=$1`, command, string(cascade), metadata).Scan(&valid)
					} else {
						err = tx.QueryRow(ctx, `SELECT to_jsonb(u)=$2::jsonb FROM session_store.session_updates u
 WHERE tenant_id='update-plan-a' AND command_id=$1`, command, before).Scan(&valid)
					}
					if err != nil || !valid {
						t.Fatal("point disposal changed the wrong row, retained metadata or snapshot pair", valid, err)
					}
					rows, err = accountSetWorkPlanQuery(ctx, tx, disposeSQL, args...)
					if err != nil {
						t.Fatal("execute exact no-op disposal replay or scope miss", err)
					}
					for rows.Next() {
						t.Error("non-returning disposal unexpectedly returned a row")
					}
					rows.Close()
					if err := rows.Err(); err != nil || rows.CommandTag().RowsAffected() != 0 {
						t.Fatal("disposal replay or scope miss did not affect zero rows", rows.CommandTag(), err)
					}
					if sample > 0 {
						t.Logf("warm_sample=%d planning_ms=%g execution_ms=%g client_explain=%s matched=%d root_shared_hit=%g root_shared_read=%g root_dirtied=%g root_written=%g", sample, plan.PlanningTime, plan.ExecutionTime, elapsed, test.matched, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks, plan.Plan.SharedDirtiedBlocks, plan.Plan.SharedWrittenBlocks)
					}
				}()
			}
			assertCorpus(t)
		})
	}
	assertCorpus(t)
}

func assertUpdateSnapshotDisposalPointPlan(t *testing.T, node adminRevokePairQueryPlan, matched int) {
	t.Helper()
	if node.Relation == "session_updates" && strings.Contains(node.NodeType, "Scan") {
		exactIndex := node.Index == "session_updates_pkey" ||
			node.Index == "session_updates_subject_order" && strings.Contains(node.IndexCondition, "user_id")
		if !exactIndex || node.ActualRows*node.ActualLoops != float64(matched) {
			t.Errorf("disposal lost exact indexed work or matched the wrong scope: %+v; want matched=%d", node, matched)
		}
	}
	for _, child := range node.Plans {
		assertUpdateSnapshotDisposalPointPlan(t, child, matched)
	}
}

func assertUpdateSnapshotSubjectOrderPlan(t *testing.T, node adminRevokePairQueryPlan) {
	t.Helper()
	if strings.Contains(node.NodeType, "Sort") {
		t.Error("ordered update LIMIT sorted retained history instead of walking its partial index")
	}
	if node.Relation == "session_updates" && strings.Contains(node.NodeType, "Scan") {
		if node.Index != "session_updates_subject_order" || !strings.Contains(node.IndexCondition, "tenant_id") || !strings.Contains(node.IndexCondition, "user_id") {
			t.Errorf("update candidates lost exact tenant/subject partial ordered index: %+v", node)
		}
	}
	for _, child := range node.Plans {
		assertUpdateSnapshotSubjectOrderPlan(t, child)
	}
}
