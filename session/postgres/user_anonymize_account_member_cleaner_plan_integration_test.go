//go:build integration

package postgres

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestAnonymizedSessionAccountMemberQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for _, source := range []migrations.Source{
		AccountSetMigrationSource{Schema: "session_store", Version: 138},
		UserAnonymizeAccountMemberMigrationSource{Schema: "session_store", Version: 140},
	} {
		history, err := source.Load(ctx)
		if err != nil || len(history) != 1 {
			t.Fatal("load native account-member prerequisite", err)
		}
		if _, err := conn.Exec(ctx, history[0].UpSQL()); err != nil {
			t.Fatal("install actual native account-member schema and subject index", err)
		}
	}
	parent, _, _, _, _ := accountSetStorageFixture(t)
	if _, err := conn.Exec(ctx, `INSERT INTO session_store.session_account_sets
 (tenant_id,container_id,origin,audience,set_version,digest_version,digest,created_at,expires_at)
 SELECT CASE WHEN g<=49900 THEN 'plan-dense' ELSE 'plan-foreign' END,
 'container-'||lpad(g::text,6,'0'),$1,$2,1,$3,$4,$5,$6
 FROM generate_series(1,50000) g`, parent.origin, parent.audience, parent.digestVersion, parent.digest, parent.created, parent.expires); err != nil {
		t.Fatal("seed 50,000 native parent rows with tenant skew", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO session_store.session_account_members
 (tenant_id,container_id,slot,session_id,family_id,user_id)
 SELECT tenant_id,container_id,slot::smallint,container_id||'-session-'||slot::text,
 container_id||'-family-'||slot::text,
 CASE WHEN slot>1 THEN 'survivor-'||slot::text
      WHEN container_id IN ('container-049898','container-049899','container-049900') THEN 'sparse'
      ELSE 'dense' END
 FROM session_store.session_account_sets
 CROSS JOIN LATERAL generate_series(1,CASE WHEN container_id='container-000001' THEN 8 ELSE 1 END) slot;
 UPDATE session_store.session_account_sets SET active_session_id=container_id||'-session-1'
 WHERE container_id IN ('container-000001','container-000002');
 ANALYZE session_store.session_account_sets;
 ANALYZE session_store.session_account_members`); err != nil {
		t.Fatal("seed dense, sparse, foreign and eight-member native partitions", err)
	}
	var engine, columns, indexes string
	var subjectIndexBytes, memberIndexBytes, memberTableBytes int64
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
  FROM information_schema.columns WHERE table_schema='session_store' AND table_name IN ('session_account_sets','session_account_members')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='session_store' AND tablename IN ('session_account_sets','session_account_members')),
 pg_relation_size('session_store.session_account_subject_order'),
 pg_indexes_size('session_store.session_account_members'),
 pg_relation_size('session_store.session_account_members')`).Scan(&engine, &columns, &indexes, &subjectIndexBytes, &memberIndexBytes, &memberTableBytes); err != nil {
		t.Fatal("inspect engine, real column types, usable indexes and index storage", err)
	}
	assertCorpus := func(t *testing.T) {
		t.Helper()
		var sets, members, dense, sparse, foreign, changed int
		if err := conn.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.session_account_sets),count(*),
 count(*) FILTER(WHERE tenant_id='plan-dense' AND user_id='dense'),
 count(*) FILTER(WHERE tenant_id='plan-dense' AND user_id='sparse'),
 count(*) FILTER(WHERE tenant_id='plan-foreign' AND user_id='dense'),
 (SELECT count(*) FROM session_store.session_account_sets
  WHERE set_version<>1 OR active_session_id IS DISTINCT FROM
   CASE WHEN container_id IN ('container-000001','container-000002') THEN container_id||'-session-1' END)
 FROM session_store.session_account_members`).Scan(&sets, &members, &dense, &sparse, &foreign, &changed); err != nil || sets != 50000 || members != 50007 || dense != 49897 || sparse != 3 || foreign != 100 || changed != 0 {
			t.Fatal("native query corpus or rolled-back target state changed", sets, members, dense, sparse, foreign, changed, err)
		}
	}
	assertCorpus(t)
	t.Logf("engine=%s; sets=50000 members=50007 dense_subject=49897 sparse_subject=3 foreign_same_subject=100 maximum_container_members=8; subject_index_bytes=%d all_member_indexes_bytes=%d member_heap_bytes=%d; columns:\n%s\nindexes:\n%s", engine, subjectIndexBytes, memberIndexBytes, memberTableBytes, columns, indexes)
	t.Log("new subject enumeration has no predecessor; exact production builders use native binary bindings, an unforced planner and analyzed synthetic tables. One discarded warmup and three warm EXPLAIN samples per case; each transaction rolls back. Setup, verification and deferred-FK validation are excluded; client time includes EXPLAIN/encoding/transfer. No complete cleaner, admission, commit/durability, lock-contention, cold-cache, production-scale distribution, churn-equilibrium or throughput claim; rollback leaves synthetic dead tuples. Index bytes describe this corpus, not projected production storage or build/WAL/maintenance cost.")

	type statement struct {
		sql  string
		args []any
	}
	type queryCase struct {
		name, sql, relation, key string
		args                     []any
		maximum, returned        int
		candidates               []string
		setup                    []statement
		verify                   string
		verifyArgs               []any
	}
	const tenant, container = "plan-dense", "container-000001"
	const session = container + "-session-1"
	candidateSQL := accountMemberSweepCandidatesSQL("session_store")
	var cases []queryCase
	for _, partition := range []struct {
		name, tenant, subject  string
		limit, returned, first int
	}{
		{"dense-one", tenant, "dense", 1, 1, 1},
		{"dense-at-cap", tenant, "dense", 32, 32, 1},
		{"dense-lookahead", tenant, "dense", 33, 33, 1},
		{"sparse-at-cap", tenant, "sparse", 3, 3, 49898},
		{"sparse-under-cap", tenant, "sparse", 32, 3, 49898},
		{"foreign-same-subject", "plan-foreign", "dense", 32, 32, 49901},
		{"missing-subject", tenant, "absent", 32, 0, 0},
		{"missing-tenant", "plan-missing", "dense", 32, 0, 0},
	} {
		selected := make([]string, partition.returned)
		for i := range selected {
			selected[i] = fmt.Sprintf("container-%06d", partition.first+i)
		}
		cases = append(cases, queryCase{name: partition.name, sql: candidateSQL,
			relation: "session_account_members", key: "user_id", maximum: partition.limit, returned: partition.returned,
			args: []any{partition.tenant, partition.subject, int32(partition.limit)}, candidates: selected})
	}
	cases = append(cases,
		queryCase{name: "index-readiness", sql: accountMemberSweepIndexReadySQL,
			args:   []any{"session_store.session_account_subject_order", "session_store.session_account_members"},
			verify: accountMemberSweepIndexReadySQL, verifyArgs: []any{"session_store.session_account_subject_order", "session_store.session_account_members"}},
		queryCase{name: "parent-lock", sql: accountMemberSweepParentSQL("session_store"), relation: "session_account_sets", key: "container_id", maximum: 1, returned: 1, args: []any{tenant, container}},
		queryCase{name: "target-and-survivor", sql: accountMemberSweepTargetSQL("session_store"), relation: "session_account_members", key: "container_id", maximum: 8, returned: 1, args: []any{tenant, container, "dense"}},
		queryCase{name: "advance-clears-removed-active", sql: accountMemberSweepAdvanceSQL("session_store"), relation: "session_account_sets", key: "container_id", maximum: 1,
			args: []any{tenant, container, "1", session},
			verify: `SELECT set_version=2 AND active_session_id IS NULL AND origin=$3 AND audience=$4 AND digest_version=$5 AND digest=$6 AND created_at=$7 AND expires_at=$8
 FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2`,
			verifyArgs: []any{tenant, container, parent.origin, parent.audience, parent.digestVersion, parent.digest, parent.created, parent.expires}},
		queryCase{name: "delete-exact-target", sql: accountMemberSweepDeleteSQL("session_store"), relation: "session_account_members", key: "container_id", maximum: 8,
			args:       []any{tenant, container, "dense", session},
			setup:      []statement{{accountMemberSweepAdvanceSQL("session_store"), []any{tenant, container, "1", session}}},
			verify:     `SELECT count(*)=7 AND count(*) FILTER(WHERE user_id='dense' OR session_id=$3)=0 FROM session_store.session_account_members WHERE tenant_id=$1 AND container_id=$2`,
			verifyArgs: []any{tenant, container, session}},
		queryCase{name: "delete-final-parent", sql: accountMemberSweepDeleteParentSQL("session_store"), relation: "session_account_sets", key: "container_id", maximum: 1,
			args: []any{tenant, "container-000002", "2"},
			setup: []statement{
				{accountMemberSweepAdvanceSQL("session_store"), []any{tenant, "container-000002", "1", "container-000002-session-1"}},
				{accountMemberSweepDeleteSQL("session_store"), []any{tenant, "container-000002", "dense", "container-000002-session-1"}},
			},
			verify: `SELECT NOT EXISTS(SELECT 1 FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2)
 AND NOT EXISTS(SELECT 1 FROM session_store.session_account_members WHERE tenant_id=$1 AND container_id=$2)`,
			verifyArgs: []any{tenant, "container-000002"}},
	)
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			types := make([]string, len(test.args))
			for i, arg := range test.args {
				types[i] = fmt.Sprintf("%T", arg)
			}
			t.Logf("exact builder SQL=%s; native parameter values=%v types=%v; string=OID25 int32=OID23 binary_format=1", test.sql, test.args, types)
			for sample := range 4 {
				func() {
					tx, err := conn.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback account-member plan sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					for _, setup := range test.setup {
						if _, err := tx.Exec(ctx, setup.sql, setup.args...); err != nil {
							t.Fatal("stage native mutation prerequisite", err)
						}
					}
					started := time.Now()
					rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+test.sql, test.args...)
					if err != nil {
						t.Fatal("execute native account-member plan", err)
					}
					var encoded []byte
					err = readSessionAdmission(rows, &encoded)
					rows.Close()
					elapsed := time.Since(started)
					if err != nil {
						t.Fatal("read native account-member plan", err)
					}
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						PlanningTime  float64 `json:"Planning Time"`
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode native account-member plan", err)
					}
					plan := plans[0]
					if test.relation != "" {
						assertAccountSetWorkPointPlan(t, plan.Plan, test.relation, test.key, test.maximum)
					}
					if test.candidates != nil {
						assertAccountMemberSubjectOrderPlan(t, plan.Plan)
						rows, err := accountSetWorkPlanQuery(ctx, tx, test.sql, test.args...)
						if err != nil {
							t.Fatal("read exact bounded candidate result", err)
						}
						selected, err := pgx.CollectRows(rows, pgx.RowTo[string])
						if err != nil || len(selected) != len(test.candidates) {
							t.Fatal("candidate cardinality changed", selected, err)
						}
						for i, want := range test.candidates {
							if selected[i] != want {
								t.Fatalf("candidate %d=%q, want ordered container %q", i, selected[i], want)
							}
						}
					}
					if test.verify == "" {
						if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(test.returned) {
							t.Errorf("returned rows=%g, want %d", plan.Plan.ActualRows*plan.Plan.ActualLoops, test.returned)
						}
					} else {
						var valid bool
						if err := tx.QueryRow(ctx, test.verify, test.verifyArgs...).Scan(&valid); err != nil || !valid {
							t.Fatal("analyzed statement staged the wrong native outcome", err)
						}
					}
					if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
						t.Fatal("staged outcome violates native foreign keys", err)
					}
					bufferBound := float64(64)
					if test.verify != "" {
						bufferBound = 128
					}
					if plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > bufferBound {
						t.Errorf("root shared buffers=%g, want <=%g for bounded account-member work", plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks, bufferBound)
					}
					if sample > 0 {
						t.Logf("warm_sample=%d planning_ms=%g execution_ms=%g client_explain=%s returned=%g root_shared_hit=%g root_shared_read=%g root_dirtied=%g root_written=%g", sample, plan.PlanningTime, plan.ExecutionTime, elapsed, plan.Plan.ActualRows*plan.Plan.ActualLoops, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks, plan.Plan.SharedDirtiedBlocks, plan.Plan.SharedWrittenBlocks)
					}
				}()
			}
		})
	}
	assertCorpus(t)
}

func assertAccountMemberSubjectOrderPlan(t *testing.T, node adminRevokePairQueryPlan) {
	t.Helper()
	if strings.Contains(node.NodeType, "Sort") {
		t.Error("ordered LIMIT sorted the subject history instead of walking its index")
	}
	if node.Relation == "session_account_members" && strings.Contains(node.NodeType, "Scan") {
		if node.Index != "session_account_subject_order" || !strings.Contains(node.IndexCondition, "tenant_id") || !strings.Contains(node.IndexCondition, "user_id") {
			t.Errorf("subject enumeration lost its exact tenant/subject ordered index: %+v", node)
		}
	}
	for _, child := range node.Plans {
		assertAccountMemberSubjectOrderPlan(t, child)
	}
}
