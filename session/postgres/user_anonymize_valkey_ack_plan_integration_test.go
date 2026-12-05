//go:build integration

package postgres

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestAnonymizedSessionCacheAcknowledgementQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{
		UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 184},
		UserAnonymizeCacheInvalidationMigrationSource{Schema: "session_store", Version: 185},
		UserAnonymizeCacheAcknowledgementMigrationSource{Schema: "session_store", Version: 186},
	})
	// Retain the native checks, FKs, progress and acknowledgement guards.
	// Opaque checkpoint bytes approximate row width, not authenticated evidence
	// or actual external invalidation. Every seeded progress row is exhausted.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,user_id,'active',1 FROM
 (VALUES ('cache-ack-plan-a'),('cache-ack-plan-b')) tenants(tenant)
 CROSS JOIN (VALUES ('subject'),('neighbor')) users(user_id);
WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),CASE WHEN g<=19800 THEN 'cache-ack-plan-a' ELSE 'cache-ack-plan-b' END,
 'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,20000) g RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims;
INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
SELECT CASE WHEN g<=19800 THEN 'cache-ack-plan-a' ELSE 'cache-ack-plan-b' END,
 lpad(g::text,21,'0')||'A',1,CASE WHEN g%2=1 THEN 'subject' ELSE 'neighbor' END,
 decode(lpad(to_hex(g),32,'0'),'hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('02',32),'hex'),1,2,1,2,g,g+1,false,1,7,'cache-ack-event-'||g::text,
 'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
FROM generate_series(1,20000) g;
INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinal,m.consumer_id,1,decode(repeat('03',32),'hex')
FROM identity.user_anonymize_cascades c
CROSS JOIN (VALUES (0,'identity/session'),(1,'identity/session/valkey'),(2,'identity/email'),(3,'identity/password')) m(ordinal,consumer_id);
INSERT INTO session_store.user_anonymize_cache_progress
 (tenant_id,cascade_id,generation,projection_digest,revision,after_session_id,confirmed_count,exhausted)
SELECT tenant_id,cascade_id,generation,decode(repeat('62',32),'hex'),1,'session-000016',16,true
FROM identity.user_anonymize_cascades;
INSERT INTO session_store.user_anonymize_cache_acknowledgements
 (tenant_id,cascade_id,generation,projection_digest,progress_revision,occurred_at,key_version,acknowledgement)
SELECT tenant_id,cascade_id,generation,projection_digest,revision,now(),1,decode(repeat('5a',256),'hex')
FROM session_store.user_anonymize_cache_progress WHERE cascade_id<>lpad('20000',21,'0')||'A';
ANALYZE identity.user_anonymize_cascades;
ANALYZE identity.user_anonymize_consumers;
ANALYZE session_store.user_anonymize_cache_progress;
ANALYZE session_store.user_anonymize_cache_acknowledgements`); err != nil {
		t.Fatal("populate analyzed native cache acknowledgement corpus", err)
	}
	var engine string
	var acknowledgements, dense, sparse, progress, cascades, consumers int
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),count(*),
 count(*) FILTER(WHERE tenant_id='cache-ack-plan-a'),count(*) FILTER(WHERE tenant_id='cache-ack-plan-b'),
 (SELECT count(*) FROM session_store.user_anonymize_cache_progress),
 (SELECT count(*) FROM identity.user_anonymize_cascades),
 (SELECT count(*) FROM identity.user_anonymize_consumers)
FROM session_store.user_anonymize_cache_acknowledgements`).Scan(&engine, &acknowledgements, &dense, &sparse, &progress, &cascades, &consumers); err != nil ||
		acknowledgements != 19999 || dense != 19800 || sparse != 199 || progress != 20000 || cascades != 20000 || consumers != 80000 {
		t.Fatal("unexpected cache acknowledgement corpus", acknowledgements, dense, sparse, progress, cascades, consumers, err)
	}
	t.Logf("PostgreSQL=%s pgx_mode=%v acknowledgements=%d dense=%d sparse=%d progress=%d cascades=%d manifest_consumers=%d; synthetic acknowledgement bytes=256",
		engine, pool.Raw().Config().ConnConfig.DefaultQueryExecMode, acknowledgements, dense, sparse, progress, cascades, consumers)
	t.Log("Exact new read/insert SQL and native bindings, unforced planner, one discarded warmup and three warm serial JSON EXPLAIN samples. Native FK and exhausted-progress insert guard remain enabled. Every sample rolls back. Setup and pool acquisition excluded; no acknowledgement-authentication, Valkey/cache I/O, full completion latency, commit/durability, cold-cache, concurrency or production-throughput claim.")

	readSQL := sessionCacheAcknowledgementSQL("session_store")
	for _, test := range []struct {
		name, tenant, generation, subject, retention string
		ordinal                                      int
		want                                         float64
	}{
		{"read-dense", "cache-ack-plan-a", "1", "subject", "7", 1, 1},
		{"read-sparse", "cache-ack-plan-b", "1", "subject", "7", 19999, 1},
		{"read-wrong-subject", "cache-ack-plan-a", "1", "neighbor", "7", 1, 0},
		{"read-wrong-tenant", "cache-ack-plan-b", "1", "subject", "7", 1, 0},
		{"read-wrong-retention", "cache-ack-plan-a", "1", "subject", "8", 1, 0},
		{"read-missing-generation", "cache-ack-plan-a", "2", "subject", "7", 1, 0},
		{"read-absent-acknowledgement", "cache-ack-plan-b", "1", "neighbor", "7", 20000, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, fmt.Sprintf("%021dA", test.ordinal), test.generation, test.subject, test.retention}
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback cache acknowledgement read sample", err)
						}
					}()
					plan := explainSSOPreAuthPointSample(t, ctx, tx, readSQL, args, sample)
					if returned := plan.ActualRows * plan.ActualLoops; returned != test.want {
						t.Fatalf("cache acknowledgement lookup returned %g rows, want %g", returned, test.want)
					}
					assertSessionCacheAcknowledgementPointPlan(t, plan, "user_anonymize_cache_acknowledgements", "user_anonymize_cache_progress", "user_anonymize_consumers", "user_anonymize_cascades")
				}()
			}
		})
	}

	insertSQL := insertSessionCacheAcknowledgementSQL("session_store")
	newCascade := fmt.Sprintf("%021dA", 20000)
	projection := bytes.Repeat([]byte{0x62}, 32)
	wire := bytes.Repeat([]byte{0x5a}, 256)
	occurred := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name, tenant, cascade string
		projection            []byte
		inserted              bool
	}{
		{"insert-eligible", "cache-ack-plan-b", newCascade, projection, true},
		{"insert-wrong-projection", "cache-ack-plan-b", newCascade, bytes.Repeat([]byte{0x63}, 32), false},
		{"insert-wrong-tenant", "cache-ack-plan-a", newCascade, projection, false},
		{"insert-absent-progress", "cache-ack-plan-b", fmt.Sprintf("%021dA", 20001), projection, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.cascade, "1", test.projection, int64(1), occurred, int64(1), wire}
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback cache acknowledgement insert sample", err)
						}
					}()
					plan := explainSSOPreAuthPointSample(t, ctx, tx, insertSQL, args, sample)
					assertSessionCacheAcknowledgementPointPlan(t, plan, "user_anonymize_cache_progress")
					if plan.NodeType != "ModifyTable" || plan.ActualRows*plan.ActualLoops != 0 {
						t.Fatal("instrumented insert changed its native non-returning operation")
					}
					var count int
					var exact bool
					if err := tx.QueryRow(ctx, `SELECT count(*),COALESCE(bool_and(projection_digest=$3 AND progress_revision=1
 AND occurred_at=$4 AND key_version=1 AND acknowledgement=$5),false)
 FROM session_store.user_anonymize_cache_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`,
						test.tenant, test.cascade, projection, occurred, wire).Scan(&count, &exact); err != nil {
						t.Fatal("read instrumented insert result", err)
					}
					wantCount := 0
					if test.inserted {
						wantCount = 1
					}
					if count != wantCount || exact != test.inserted {
						t.Fatal("instrumented insert changed the wrong scope or checkpoint", count, wantCount, exact)
					}
				}()
			}
		})
	}
	var persisted int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.user_anonymize_cache_acknowledgements`).Scan(&persisted); err != nil || persisted != acknowledgements {
		t.Fatal("rollback failed to preserve the original acknowledgement corpus", persisted, err)
	}
}

func assertSessionCacheAcknowledgementPointPlan(t *testing.T, root ssoPreAuthDispositionQueryPlan, relations ...string) {
	t.Helper()
	seen := make(map[string]bool)
	var visit func(ssoPreAuthDispositionQueryPlan)
	visit = func(node ssoPreAuthDispositionQueryPlan) {
		examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck + node.RemovedJoinFilter) * node.ActualLoops
		manifestOrdinal := node.Relation == "user_anonymize_consumers" && node.Index == "user_anonymize_consumers_tenant_id_cascade_id_generation_or_key"
		maximum := float64(1)
		if manifestOrdinal {
			// The native ordinal CHECK and per-scope uniqueness bound the
			// manifest slice; this fixture contains four entries per cascade.
			maximum = 4
		}
		if node.ActualLoops > 1 || examined > maximum {
			t.Errorf("cache acknowledgement exceeded bounded point work: node=%s relation=%s loops=%g examined=%g maximum=%g", node.NodeType, node.Relation, node.ActualLoops, examined, maximum)
		}
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			seen[node.Relation] = true
			keyed := (node.Index == node.Relation+"_pkey" || manifestOrdinal) && !strings.Contains(node.NodeType, "Seq Scan")
			for _, key := range []string{"tenant_id", "cascade_id", "generation"} {
				keyed = keyed && strings.Contains(node.IndexCondition, key)
			}
			if node.Relation == "user_anonymize_consumers" && !manifestOrdinal {
				keyed = keyed && strings.Contains(node.IndexCondition, "consumer_id")
			}
			if !keyed {
				t.Errorf("cache acknowledgement lacks exact-scope index access: node=%s relation=%s index=%s examined=%g", node.NodeType, node.Relation, node.Index, examined)
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	for _, relation := range relations {
		if !seen[relation] {
			t.Errorf("cache acknowledgement plan omitted %s", relation)
		}
	}
}
