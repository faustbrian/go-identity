//go:build integration

package postgres

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestAnonymizedSessionResidueQueryPlanAtScale(t *testing.T) {
	ctx, pool, _ := anonymizedSessionPayloadDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	installSessionCompletionCleanupFixture(t, ctx, pool)
	_, record := anonymousSessionMappingFixture(t)
	payload, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal("encode native-width synthetic session", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,user_id,'active',1 FROM
 (VALUES ('residual-plan-a'),('residual-plan-b')) tenants(tenant)
 CROSS JOIN (VALUES ('target'),('neighbor'),('sparse'),('method-only'),('method-sparse')) users(user_id);
 INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at)
 SELECT tenant_id,'family-'||user_id,user_id,1,'active','2020-01-02T03:04:05.000000000Z'
 FROM identity.users WHERE tenant_id IN ('residual-plan-a','residual-plan-b')`); err != nil {
		t.Fatal("seed exact synthetic session owners", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions
 (tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
 SELECT tenant_id,'residual-'||user_id||'-'||lpad(n::text,6,'0'),user_id,'family-'||user_id,1,1,
 CASE WHEN n%2=0 THEN 'revoked' ELSE 'active' END,1,
 sha256(convert_to(tenant_id||':'||user_id||':'||n::text,'UTF8')),'2099-01-02T03:04:05.000000000Z',
 $1::jsonb||jsonb_build_object('TenantID',tenant_id,'SessionID','residual-'||user_id||'-'||lpad(n::text,6,'0'),
 'UserID',user_id,'FamilyID','family-'||user_id,'Version',1,'FamilyVersion',1)
 FROM (VALUES ('residual-plan-a','neighbor',19000),('residual-plan-a','sparse',3),
 ('residual-plan-b','target',1000)) owners(tenant_id,user_id,cardinality)
 CROSS JOIN LATERAL generate_series(1,cardinality) n`, pgx.QueryExecModeExec, string(payload)); err != nil {
		t.Fatal("seed dense, sparse and foreign native session rows", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.last_login_methods
 (tenant_id,user_id,namespace,notice_version,consented_at)
 SELECT tenant_id,user_id,'namespace-'||lpad(n::text,6,'0'),'notice-v1','2026-01-01T10:00:00.000000000Z'
 FROM (VALUES ('residual-plan-a','method-only',19000),('residual-plan-a','method-sparse',3),
 ('residual-plan-b','target',1000)) owners(tenant_id,user_id,cardinality)
 CROSS JOIN LATERAL generate_series(1,cardinality) n;
 ANALYZE session_store.sessions;
 ANALYZE session_store.last_login_methods;
 ANALYZE session_store.session_account_members;
 ANALYZE session_store.session_updates;
 ANALYZE session_store.session_rotations;
 ANALYZE session_store.organization_selections;
 ANALYZE session_store.sso_recovery_sessions;
 ANALYZE session_store.preauth_transactions`); err != nil {
		t.Fatal("seed and analyze the synthetic residual corpus", err)
	}
	var engine, columns, indexes string
	var sessions, methods int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='session_store' AND table_name IN ('sessions','last_login_methods')),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='session_store' AND tablename IN ('sessions','last_login_methods')),
 (SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM session_store.last_login_methods)`).Scan(&engine, &columns, &indexes, &sessions, &methods); err != nil || sessions != 20003 || methods != 20003 {
		t.Fatal("inspect the native residual corpus", sessions, methods, err)
	}
	query := anonymizedSessionResidueSQL("session_store")
	t.Logf("engine=%s columns=%s indexes=%s; sessions=%d last_login_methods=%d; each populated relation has 19000 dense neighboring rows, 3 sparse rows and 1000 foreign-tenant target rows; other six residual classes empty; SQL=%s; native string OID25 binary bindings", engine, columns, indexes, sessions, methods, query)
	t.Log("New query has no predecessor. Unforced planner, one discarded warmup and three warm serial EXPLAIN samples per case. Drained cases must execute all eight probes; populated relations must examine at most one row, with exact indexed access for absent probes. A dense positive may use an immediate one-row sequential hit. The scalar statement has a generous 96-buffer budget across eight probes, not a latency threshold. Setup, readiness, admission/user lock, pool acquisition, complete acknowledgement/commit, contention and cold cache are excluded; synthetic local data does not establish production throughput or all-class dense-history performance.")
	for _, test := range []struct {
		name, tenant, user string
		remaining          bool
	}{
		{"drained-target", "residual-plan-a", "target", false},
		{"missing-tenant", "residual-plan-missing", "target", false},
		{"dense-session", "residual-plan-a", "neighbor", true},
		{"sparse-session", "residual-plan-a", "sparse", true},
		{"dense-last-login", "residual-plan-a", "method-only", true},
		{"sparse-last-login", "residual-plan-a", "method-sparse", true},
		{"same-subject-foreign-tenant", "residual-plan-b", "target", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.user}
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback residual plan sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...)
					if err != nil {
						t.Fatal("execute exact residual EXPLAIN", err)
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
						t.Fatal("decode native residual plan", err)
					}
					plan := plans[0].Plan
					seen := make(map[string]bool)
					var inspect func(adminRevokePairQueryPlan)
					inspect = func(node adminRevokePairQueryPlan) {
						if node.Relation != "" && node.ActualLoops > 0 {
							seen[node.Relation] = true
						}
						if (node.Relation == "sessions" || node.Relation == "last_login_methods") && node.ActualLoops > 0 {
							examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
							index := "session_owner_order"
							if node.Relation == "last_login_methods" {
								index = "last_login_methods_pkey"
							}
							indexed := node.Index == index && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "user_id")
							immediatePositive := test.remaining && node.NodeType == "Seq Scan" && node.ActualRows == 1 && examined == 1
							if (!indexed && !immediatePositive) || node.ActualLoops != 1 || examined > 1 {
								t.Fatalf("residual probe exceeded exact tenant/user indexed work: %s", raw)
							}
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plan)
					if !test.remaining {
						for _, relation := range []string{"sessions", "session_account_members", "last_login_methods", "session_updates", "session_rotations", "organization_selections", "sso_recovery_sessions", "preauth_transactions"} {
							if !seen[relation] {
								t.Fatalf("drained residual plan did not execute %s probe: %s", relation, raw)
							}
						}
					}
					if plan.ActualRows*plan.ActualLoops != 1 || plan.SharedHitBlocks+plan.SharedReadBlocks > 96 {
						t.Fatalf("residual scalar result or eight-probe buffer bound changed: %s", raw)
					}
					rows, err = accountSetWorkPlanQuery(ctx, tx, query, args...)
					if err != nil {
						t.Fatal("execute exact residual result query", err)
					}
					var remaining bool
					err = readSessionAdmission(rows, &remaining)
					rows.Close()
					if err != nil || remaining != test.remaining {
						t.Fatal("residual result does not match scoped synthetic data", remaining, err)
					}
					if sample > 0 {
						t.Logf("warm_sample=%d remaining=%t server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g", sample, remaining, plans[0].ExecutionTime, elapsed, plan.SharedHitBlocks, plan.SharedReadBlocks)
					}
				}()
			}
		})
	}
}
