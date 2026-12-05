//go:build integration

package postgres

import (
	"fmt"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestSessionAnonymizationCheckpointQueryPlanAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{
		UserAnonymizeSessionAcknowledgementMigrationSource{Schema: "session_store", Version: 184},
	})
	// This corpus retains native checks, FKs and indexes. Repeated opaque
	// checkpoint bytes approximate row width, not authenticated evidence;
	// acknowledgement verification and lifecycle admission are tested elsewhere.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,user_id,'active',1 FROM
 (VALUES ('checkpoint-plan-a'),('checkpoint-plan-b')) tenants(tenant)
 CROSS JOIN (VALUES ('plan-user'),('plan-neighbor')) users(user_id);
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),
 CASE WHEN g<=19800 THEN 'checkpoint-plan-a' ELSE 'checkpoint-plan-b' END,
 'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,20000) g RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims;
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
SELECT CASE WHEN g<=19800 THEN 'checkpoint-plan-a' ELSE 'checkpoint-plan-b' END,
 lpad(g::text,21,'0')||'A',1,CASE WHEN g%2=1 THEN 'plan-user' ELSE 'plan-neighbor' END,
 decode(lpad(to_hex(g),32,'0'),'hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('02',32),'hex'),1,2,1,2,g,g+1,false,1,7,'plan-event-'||g::text,
 'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
FROM generate_series(1,20000) g;
INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinal,m.consumer_id,1,decode(repeat('03',32),'hex')
FROM identity.user_anonymize_cascades c
CROSS JOIN (VALUES (0,'identity/session'),(1,'identity/email'),(2,'identity/password'),(3,'identity/cache')) m(ordinal,consumer_id);
INSERT INTO session_store.user_anonymize_acknowledgements
 (tenant_id,cascade_id,generation,occurred_at,key_version,acknowledgement)
SELECT tenant_id,cascade_id,generation,now(),1,decode(repeat('5a',256),'hex')
FROM identity.user_anonymize_cascades;
ANALYZE identity.user_anonymize_cascades;
ANALYZE identity.user_anonymize_consumers;
ANALYZE session_store.user_anonymize_acknowledgements`); err != nil {
		t.Fatal("populate analyzed native checkpoint, cascade and consumer corpus", err)
	}
	var checkpoints, cascades, consumers, dense, sparse int
	var engine string
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),count(*),
 count(*) FILTER(WHERE tenant_id='checkpoint-plan-a'),count(*) FILTER(WHERE tenant_id='checkpoint-plan-b'),
 (SELECT count(*) FROM identity.user_anonymize_cascades),
 (SELECT count(*) FROM identity.user_anonymize_consumers)
FROM session_store.user_anonymize_acknowledgements`).Scan(&engine, &checkpoints, &dense, &sparse, &cascades, &consumers); err != nil ||
		checkpoints != 20000 || cascades != 20000 || consumers != 80000 || dense != 19800 || sparse != 200 {
		t.Fatal("unexpected synthetic checkpoint cardinalities", checkpoints, cascades, consumers, dense, sparse, err)
	}
	t.Logf("PostgreSQL=%s pgx_mode=%v checkpoints=%d cascades=%d manifest_consumers=%d dense_tenant=%d sparse_tenant=%d; synthetic checkpoint bytes=256",
		engine, pool.Raw().Config().ConnConfig.DefaultQueryExecMode, checkpoints, cascades, consumers, dense, sparse)
	t.Log("Exact new status query with five native string bindings, unforced planner, one discarded warmup and three warm serial JSON EXPLAIN samples per case. Setup and pool acquisition excluded. This measures bounded lookup work, not acknowledgement authentication, complete completion/status latency, transaction durability, cold-cache, concurrency or production throughput.")

	query := sessionAnonymizationCheckpointSQL(pgx.Identifier{"session_store"}.Sanitize())
	for _, test := range []struct {
		name, tenant, generation, user, retention string
		ordinal                                   int
		want                                      float64
	}{
		{"dense-existing", "checkpoint-plan-a", "1", "plan-user", "7", 1, 1},
		{"sparse-existing", "checkpoint-plan-b", "1", "plan-user", "7", 19999, 1},
		{"wrong-user", "checkpoint-plan-a", "1", "plan-neighbor", "7", 1, 0},
		{"wrong-tenant", "checkpoint-plan-b", "1", "plan-user", "7", 1, 0},
		{"wrong-retention", "checkpoint-plan-a", "1", "plan-user", "8", 1, 0},
		{"missing-generation", "checkpoint-plan-a", "2", "plan-user", "7", 1, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, fmt.Sprintf("%021dA", test.ordinal), test.generation, test.user, test.retention}
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback checkpoint lookup sample", err)
						}
					}()
					plan := explainSSOPreAuthPointSample(t, ctx, tx, query, args, sample)
					if returned := plan.ActualRows * plan.ActualLoops; returned != test.want {
						t.Fatalf("checkpoint lookup returned %g rows, want %g", returned, test.want)
					}
					assertSessionCheckpointPointPlan(t, plan)
				}()
			}
		})
	}
}

func assertSessionCheckpointPointPlan(t *testing.T, root ssoPreAuthDispositionQueryPlan) {
	t.Helper()
	seen := make(map[string]bool)
	var visit func(ssoPreAuthDispositionQueryPlan)
	visit = func(node ssoPreAuthDispositionQueryPlan) {
		examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck + node.RemovedJoinFilter) * node.ActualLoops
		manifestOrdinal := node.Relation == "user_anonymize_consumers" &&
			node.Index == "user_anonymize_consumers_tenant_id_cascade_id_generation_or_key"
		maximumExamined := float64(1)
		if manifestOrdinal {
			// The native cascade migration constrains ordinal to 0..27 and
			// makes it unique per scope. This fixture has four consumers;
			// filtering that single scoped index slice is also bounded.
			maximumExamined = 4
		}
		if node.ActualLoops > 1 || examined > maximumExamined {
			t.Errorf("checkpoint lookup exceeded bounded row/join work: node=%s relation=%s loops=%g examined=%g maximum=%g", node.NodeType, node.Relation, node.ActualLoops, examined, maximumExamined)
		}
		if node.Relation != "" {
			seen[node.Relation] = true
			keyed := (node.Index == node.Relation+"_pkey" || manifestOrdinal) && !strings.Contains(node.NodeType, "Seq Scan")
			for _, key := range []string{"tenant_id", "cascade_id", "generation"} {
				keyed = keyed && strings.Contains(node.IndexCondition, key)
			}
			if node.Relation == "user_anonymize_consumers" && !manifestOrdinal {
				keyed = keyed && strings.Contains(node.IndexCondition, "consumer_id")
			}
			if !keyed {
				t.Errorf("checkpoint lookup lacks bounded exact-scope index access: node=%s relation=%s index=%s examined=%g", node.NodeType, node.Relation, node.Index, examined)
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	for _, relation := range []string{"user_anonymize_acknowledgements", "user_anonymize_cascades", "user_anonymize_consumers"} {
		if !seen[relation] {
			t.Errorf("checkpoint plan omitted %s", relation)
		}
	}
}
