//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestAccountSetWorkPointQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for _, source := range []migrations.Source{
		AccountSetMigrationSource{Schema: "session_store", Version: 138},
		AccountSetEffectMigrationSource{Schema: "session_store", Version: 139},
	} {
		history, err := source.Load(ctx)
		if err != nil || len(history) != 1 {
			t.Fatal("load native account-set migration", err)
		}
		if _, err := conn.Exec(ctx, history[0].UpSQL()); err != nil {
			t.Fatal("install actual native account-set schema", err)
		}
	}
	parent, _, _, _, _ := accountSetStorageFixture(t)
	var now time.Time
	if err := conn.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	parent.created = now.UTC().Add(-time.Minute).Format(storedTimeLayout)
	parent.expires = now.UTC().Add(time.Hour).Format(storedTimeLayout)
	if _, err := conn.Exec(ctx, `INSERT INTO session_store.session_account_sets
 (tenant_id,container_id,origin,audience,set_version,digest_version,digest,created_at,expires_at)
 SELECT CASE WHEN g<=49900 THEN 'plan-dense' ELSE 'plan-sparse' END,
        'container-'||lpad(g::text,6,'0'),$1,$2,1,$3,$4,$5,$6
 FROM generate_series(1,50000) g`, parent.origin, parent.audience, parent.digestVersion, parent.digest, parent.created, parent.expires); err != nil {
		t.Fatal("seed 50,000 native sets with the authenticated-read corpus skew", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO session_store.session_account_members
 (tenant_id,container_id,slot,session_id,family_id,user_id)
 SELECT tenant_id,container_id,slot::smallint,
        container_id||'-session-'||slot::text,
        container_id||'-family-'||slot::text,
        container_id||'-user-'||slot::text
 FROM session_store.session_account_sets
 CROSS JOIN LATERAL generate_series(1,CASE WHEN container_id='container-000001' THEN 8 ELSE 1 END) slot`); err != nil {
		t.Fatal("seed bounded dense and sparse native memberships", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO session_store.session_account_set_effects(tenant_id,command_id,binding_digest)
 SELECT tenant_id,'command-'||container_id,sha256(convert_to('retained-effect-'||container_id,'UTF8'))
 FROM session_store.session_account_sets`); err != nil {
		t.Fatal("seed 50,000 retained native effect rows", err)
	}
	if _, err := conn.Exec(ctx, `UPDATE session_store.session_account_sets
 SET active_session_id=container_id||'-session-1'
 WHERE container_id IN ('container-000001','container-049901');
 ANALYZE session_store.session_account_sets;
 ANALYZE session_store.session_account_members;
 ANALYZE session_store.session_account_set_effects`); err != nil {
		t.Fatal("prepare representative targets and planner statistics", err)
	}
	var engine, columns, indexes string
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
  FROM information_schema.columns WHERE table_schema='session_store' AND table_name IN ('session_account_sets','session_account_members','session_account_set_effects')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='session_store' AND tablename IN ('session_account_sets','session_account_members','session_account_set_effects'))`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal("inspect actual engine, column types and indexes", err)
	}
	assertCorpus := func(t *testing.T) {
		t.Helper()
		var sets, dense, sparse, members, effects, changedTargets int
		if err := conn.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id='plan-dense'),count(*) FILTER(WHERE tenant_id='plan-sparse'),
 (SELECT count(*) FROM session_store.session_account_members),
 (SELECT count(*) FROM session_store.session_account_set_effects),
 count(*) FILTER(WHERE container_id IN ('container-000001','container-049901') AND
 (set_version<>1 OR active_session_id IS DISTINCT FROM container_id||'-session-1'))
 FROM session_store.session_account_sets`).Scan(&sets, &dense, &sparse, &members, &effects, &changedTargets); err != nil || sets != 50000 || dense != 49900 || sparse != 100 || members != 50007 || effects != 50000 || changedTargets != 0 {
			t.Fatal("native query corpus or rolled-back target state changed", sets, dense, sparse, members, effects, changedTargets, err)
		}
	}
	assertCorpus(t)
	t.Logf("engine=%s; sets=50000 dense=49900 sparse=100 members=50007 retained_effects=50000; columns:\n%s\nindexes:\n%s", engine, columns, indexes)
	t.Log("new Work statements have no predecessor; measure exact production builders with native Work fixed OID/binary parameters, normal unforced planner and analyzed synthetic tables; one discarded warmup and three warm samples, each in its own rolled-back transaction. Setup, pool acquisition, final constraint validation and verification are excluded; client EXPLAIN includes encoding and instrumentation. No complete Work/helper/endpoint, lock-contention, commit/durability, cold-cache, production, churn-equilibrium or throughput claim; rollback itself leaves synthetic dead tuples.")
	for _, target := range []struct {
		name, tenant, container string
		members                 int
	}{
		{"dense", "plan-dense", "container-000001", 8},
		{"sparse", "plan-sparse", "container-049901", 1},
	} {
		t.Run(target.name, func(t *testing.T) {
			tenant, container := target.tenant, target.container
			active := container + "-session-1"
			lockArgs := []any{tenant, container, parent.origin, parent.audience, parent.digestVersion, parent.digest}
			advanceArgs := []any{tenant, container, "2", active, "1", parent.origin, parent.audience, parent.digestVersion, parent.digest, parent.created, parent.expires}
			fresh := "container-new-" + target.name
			firstArgs := []any{tenant, fresh, parent.origin, parent.audience, parent.digestVersion, parent.digest, parent.created, parent.expires, fresh + "-session-1", int16(1), fresh + "-family-1", fresh + "-user-1"}
			conflictFirst := append([]any(nil), firstArgs...)
			conflictFirst[1], conflictFirst[8], conflictFirst[10], conflictFirst[11] = container, active, container+"-family-1", container+"-user-1"
			missingLock := append([]any(nil), lockArgs...)
			missingLock[1] = "container-absent-000001"
			wrongDigest := append([]any(nil), lockArgs...)
			wrongDigest[5] = make([]byte, 32)
			staleAdvance := append([]any(nil), advanceArgs...)
			staleAdvance[4] = "2"
			missingAdvance := append([]any(nil), advanceArgs...)
			missingAdvance[1] = "container-absent-000001"
			retainedCommand := "command-" + container
			newCommand := "command-new-" + target.name
			type queryCase struct {
				name, sql, relation, key string
				args                     []any
				maximum, returned        int
				verify                   string
				verifyArgs               []any
			}
			cases := []queryCase{
				{name: "parent-lock-hit", sql: accountSetParentLockSQL("session_store"), relation: "session_account_sets", key: "container_id", args: lockArgs, maximum: 1, returned: 1},
				{name: "parent-lock-missing", sql: accountSetParentLockSQL("session_store"), relation: "session_account_sets", key: "container_id", args: missingLock, maximum: 1},
				{name: "parent-lock-wrong-digest", sql: accountSetParentLockSQL("session_store"), relation: "session_account_sets", key: "container_id", args: wrongDigest, maximum: 1},
				{name: "members-hit", sql: accountSetMemberLookupSQL("session_store"), relation: "session_account_members", key: "container_id", args: []any{tenant, container}, maximum: 8, returned: target.members},
				{name: "members-missing", sql: accountSetMemberLookupSQL("session_store"), relation: "session_account_members", key: "container_id", args: []any{tenant, "container-absent-000001"}, maximum: 8},
				{name: "first-insert", sql: accountSetFirstInsertSQL("session_store"), args: firstArgs,
					verify: `SELECT count(*)=1 FROM session_store.session_account_sets p JOIN session_store.session_account_members m USING(tenant_id,container_id) WHERE p.tenant_id=$1 AND p.container_id=$2 AND p.set_version=1 AND m.slot=1 AND p.active_session_id=m.session_id`, verifyArgs: []any{tenant, fresh}},
				{name: "first-insert-conflict", sql: accountSetFirstInsertSQL("session_store"), args: conflictFirst,
					verify: `SELECT set_version=1 AND active_session_id=$3 FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2`, verifyArgs: []any{tenant, container, active}},
				{name: "advance-hit", sql: accountSetAdvanceSQL("session_store"), relation: "session_account_sets", key: "container_id", args: advanceArgs, maximum: 1,
					verify: `SELECT set_version=2 AND active_session_id=$3 FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2`, verifyArgs: []any{tenant, container, active}},
				{name: "advance-stale", sql: accountSetAdvanceSQL("session_store"), relation: "session_account_sets", key: "container_id", args: staleAdvance, maximum: 1,
					verify: `SELECT set_version=1 FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2`, verifyArgs: []any{tenant, container}},
				{name: "advance-missing", sql: accountSetAdvanceSQL("session_store"), relation: "session_account_sets", key: "container_id", args: missingAdvance, maximum: 1,
					verify: `SELECT NOT EXISTS(SELECT 1 FROM session_store.session_account_sets WHERE tenant_id=$1 AND container_id=$2)`, verifyArgs: []any{tenant, missingAdvance[1]}},
				{name: "append-conflict", sql: accountSetAppendSQL("session_store"), args: []any{tenant, container, int16(1), active, container + "-family-1", container + "-user-1"},
					verify: `SELECT count(*)=$3 FROM session_store.session_account_members WHERE tenant_id=$1 AND container_id=$2`, verifyArgs: []any{tenant, container, target.members}},
				{name: "effect-hit", sql: accountSetEffectLookupSQL("session_store"), relation: "session_account_set_effects", key: "command_id", args: []any{tenant, retainedCommand}, maximum: 1, returned: 1},
				{name: "effect-missing", sql: accountSetEffectLookupSQL("session_store"), relation: "session_account_set_effects", key: "command_id", args: []any{tenant, newCommand}, maximum: 1},
				{name: "effect-insert", sql: accountSetEffectInsertSQL("session_store"), args: []any{tenant, newCommand, parent.digest},
					verify: `SELECT count(*)=1 FROM session_store.session_account_set_effects WHERE tenant_id=$1 AND command_id=$2 AND binding_digest=$3`, verifyArgs: []any{tenant, newCommand, parent.digest}},
				{name: "effect-insert-conflict", sql: accountSetEffectInsertSQL("session_store"), args: []any{tenant, retainedCommand, parent.digest},
					verify: `SELECT binding_digest=sha256(convert_to('retained-effect-'||$3::text,'UTF8')) FROM session_store.session_account_set_effects WHERE tenant_id=$1 AND command_id=$2`, verifyArgs: []any{tenant, retainedCommand, container}},
			}
			// The eight-member target cannot append. Its populated dense tenant
			// still exercises a valid append on the adjacent one-member set.
			appendContainer := container
			if target.members == 8 {
				appendContainer = "container-000002"
			}
			cases = append(cases, queryCase{name: "append", sql: accountSetAppendSQL("session_store"), args: []any{tenant, appendContainer, int16(2), appendContainer + "-session-2", appendContainer + "-family-2", appendContainer + "-user-2"},
				verify: `SELECT count(*)=2 FROM session_store.session_account_members WHERE tenant_id=$1 AND container_id=$2`, verifyArgs: []any{tenant, appendContainer}})
			for _, test := range cases {
				t.Run(test.name, func(t *testing.T) {
					types := make([]string, len(test.args))
					for i, arg := range test.args {
						types[i] = fmt.Sprintf("%T", arg)
					}
					t.Logf("exact builder SQL=%s; native binding types=%v; string=OID25 int16=OID21 int64=OID20 bytes=OID17; binary format=1", test.sql, types)
					for sample := 0; sample <= 3; sample++ {
						func() {
							tx, err := conn.Begin(ctx)
							if err != nil {
								t.Fatal(err)
							}
							defer func() {
								cleanupCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
								defer stop()
								if err := tx.Rollback(cleanupCtx); err != nil {
									t.Error("rollback account-set plan sample", err)
								}
							}()
							if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
								t.Fatal(err)
							}
							started := time.Now()
							rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+test.sql, test.args...)
							if err != nil {
								t.Fatal("execute native Work plan", err)
							}
							var encoded []byte
							err = readSessionAdmission(rows, &encoded)
							rows.Close()
							elapsed := time.Since(started)
							if err != nil {
								t.Fatal("read native Work plan", err)
							}
							var plans []struct {
								Plan          adminRevokePairQueryPlan
								PlanningTime  float64 `json:"Planning Time"`
								ExecutionTime float64 `json:"Execution Time"`
							}
							if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
								t.Fatal("decode native Work plan", err)
							}
							plan := plans[0]
							if test.relation != "" {
								assertAccountSetWorkPointPlan(t, plan.Plan, test.relation, test.key, test.maximum)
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
								if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
									t.Fatal("staged outcome violates actual deferred native foreign keys", err)
								}
							}
							// At most two inserted rows, their existing indexes and FK
							// point checks fit this deliberately generous 128-page bound.
							// Read cases use the authenticated reader's 64-page bound.
							bufferBound := float64(128)
							if test.verify == "" {
								bufferBound = 64
							}
							if plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > bufferBound {
								t.Errorf("root shared buffers=%g, want <=%g", plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks, bufferBound)
							}
							if sample > 0 {
								t.Logf("warm_sample=%d planning_ms=%g execution_ms=%g client_explain=%s returned=%g root_shared_hit=%g root_shared_read=%g root_dirtied=%g root_written=%g", sample, plan.PlanningTime, plan.ExecutionTime, elapsed, plan.Plan.ActualRows*plan.Plan.ActualLoops, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks, plan.Plan.SharedDirtiedBlocks, plan.Plan.SharedWrittenBlocks)
							}
						}()
					}
				})
			}
		})
	}
	assertCorpus(t)
}

// Match the shipped Work binary profile for the only four types these exact
// account-set statements use; ordinary pgx inference is a different boundary.
func accountSetWorkPlanQuery(ctx context.Context, tx pgx.Tx, sql string, args ...any) (pgx.Rows, error) {
	codecs := pgtype.NewMap()
	values := make([][]byte, len(args))
	oids := make([]uint32, len(args))
	formats := make([]int16, len(args))
	for i, arg := range args {
		formats[i] = pgtype.BinaryFormatCode
		switch arg.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case int16:
			oids[i] = pgtype.Int2OID
		case int32:
			oids[i] = pgtype.Int4OID
		case int64:
			oids[i] = pgtype.Int8OID
		case []byte:
			oids[i] = pgtype.ByteaOID
		default:
			return nil, fmt.Errorf("unsupported account-set Work parameter type %T", arg)
		}
		encoded, err := codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			return nil, err
		}
		values[i] = encoded
	}
	return pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, sql, values, oids, formats, nil)), nil
}

func assertAccountSetWorkPointPlan(t *testing.T, root adminRevokePairQueryPlan, relation, key string, maximum int) {
	t.Helper()
	var indexed bool
	var visit func(adminRevokePairQueryPlan)
	visit = func(node adminRevokePairQueryPlan) {
		if node.Relation == relation && strings.Contains(node.NodeType, "Scan") {
			examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
			if strings.Contains(node.NodeType, "Seq Scan") || examined > float64(maximum) {
				t.Errorf("%s used %s examined=%g, want indexed work <=%d", relation, node.NodeType, examined, maximum)
			}
			if node.Index != "" && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, key) {
				indexed = true
			}
			t.Logf("access=%s relation=%s index=%s examined=%g rows=%g loops=%g", node.NodeType, relation, node.Index, examined, node.ActualRows, node.ActualLoops)
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	if !indexed {
		t.Errorf("missing exact tenant/%s indexed access to %s", key, relation)
	}
}
