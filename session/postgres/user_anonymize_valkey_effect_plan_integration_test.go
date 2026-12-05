//go:build integration

package postgres

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestAnonymizedSessionCacheInvalidationProgressQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{
		UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 184},
		UserAnonymizeCacheInvalidationMigrationSource{Schema: "session_store", Version: 185},
	})
	// Keep native domains, keys, FKs and monotonic-prefix triggers. Synthetic
	// command/projection bytes represent retained storage only, not admitted
	// work, confirmed external invalidation or a usable cache configuration.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,user_id,'active',1 FROM
 (VALUES ('cache-effect-plan-a'),('cache-effect-plan-b')) tenants(tenant)
 CROSS JOIN (VALUES ('subject'),('neighbor')) users(user_id);
 WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),CASE WHEN g<=19800 THEN 'cache-effect-plan-a' ELSE 'cache-effect-plan-b' END,
 'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,20000) g RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims;
 INSERT INTO identity.user_anonymize_cascades
 (tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,
 before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,
 legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,
 requested_at,deadline,state)
 SELECT CASE WHEN g<=19800 THEN 'cache-effect-plan-a' ELSE 'cache-effect-plan-b' END,
 lpad(g::text,21,'0')||'A',1,CASE WHEN g%2=1 THEN 'subject' ELSE 'neighbor' END,
 decode(lpad(to_hex(g),32,'0'),'hex'),'identity.user.anonymize','identity-lifecycle-consumers-v1',
 decode(repeat('02',32),'hex'),1,2,1,2,g,g+1,false,1,7,'cache-effect-event-'||g::text,
 'identity.anonymization_requested.v1',1,now(),now()+interval '1 hour','pending'
 FROM generate_series(1,20000) g;
 INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT c.tenant_id,c.cascade_id,c.generation,m.ordinal,m.consumer_id,1,decode(repeat('03',32),'hex')
 FROM identity.user_anonymize_cascades c
 CROSS JOIN (VALUES (0,'identity/session'),(1,'identity/session/valkey')) m(ordinal,consumer_id);
 INSERT INTO session_store.user_anonymize_cache_progress
 (tenant_id,cascade_id,generation,projection_digest,revision,after_session_id,confirmed_count,exhausted)
 SELECT tenant_id,cascade_id,generation,decode(repeat('62',32),'hex'),1,'session-000016',16,
 cascade_id=lpad('2',21,'0')||'A'
 FROM identity.user_anonymize_cascades WHERE cascade_id<>lpad('20000',21,'0')||'A';
 ANALYZE identity.user_anonymize_cascades;
 ANALYZE identity.user_anonymize_consumers;
 ANALYZE session_store.user_anonymize_cache_progress`); err != nil {
		t.Fatal("populate analyzed native confirmed-prefix corpus", err)
	}
	var engine, columns, indexes string
	var rows, dense, sparse, cascades, consumers int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='session_store' AND table_name='user_anonymize_cache_progress'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='session_store' AND tablename='user_anonymize_cache_progress'),count(*),
 count(*) FILTER(WHERE tenant_id='cache-effect-plan-a'),count(*) FILTER(WHERE tenant_id='cache-effect-plan-b'),
 (SELECT count(*) FROM identity.user_anonymize_cascades),(SELECT count(*) FROM identity.user_anonymize_consumers)
 FROM session_store.user_anonymize_cache_progress`).Scan(&engine, &columns, &indexes, &rows, &dense, &sparse, &cascades, &consumers); err != nil || rows != 19999 || dense != 19800 || sparse != 199 || cascades != 20000 || consumers != 40000 {
		t.Fatal("unexpected native confirmed-prefix distribution", rows, dense, sparse, cascades, consumers, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s progress=%d dense_tenant=%d sparse_tenant=%d cascade_parents=%d consumer_parents=%d; two neighboring subjects per tenant, one exhausted row, one existing-consumer row without progress", engine, columns, indexes, rows, dense, sparse, cascades, consumers)
	t.Log("New statements, no predecessor. Same native Go string/[]byte/int64/bool bindings and ordinary pgx mode as production. Unforced planner, one discarded warmup and three warm serial EXPLAIN samples per case. Writes are measured under a savepoint, rolled back before actual mutation, checked by exact affected rows and stored-prefix readback, then rolled back. Setup/pool acquisition excluded. No cache/Valkey access, lifecycle admission, full invalidation latency, commit/durability, cold-cache, concurrency or production-throughput claim.")
	projection := bytes.Repeat([]byte{0x62}, 32)
	readSQL := sessionCacheInvalidationProgressSQL("session_store")
	insertSQL := insertSessionCacheInvalidationProgressSQL("session_store")
	advanceSQL := advanceSessionCacheInvalidationProgressSQL("session_store")
	const tenant = "cache-effect-plan-a"
	cascade := fmt.Sprintf("%021dA", 1)
	newCascade := fmt.Sprintf("%021dA", 20000)
	type queryCase struct {
		name, sql, tenant, cascade, generation string
		args                                   []any
		read                                   bool
		changed                                int64
		present                                bool
		revision, count                        int64
		after                                  string
		exhausted                              bool
	}
	var cases []queryCase
	for _, test := range []struct {
		name, tenant, generation string
		ordinal                  int
		present                  bool
	}{
		{"read-dense", tenant, "1", 1, true},
		{"read-sparse", "cache-effect-plan-b", "1", 19999, true},
		{"read-absent-progress", "cache-effect-plan-b", "1", 20000, false},
		{"read-foreign-tenant", "cache-effect-plan-b", "1", 1, false},
		{"read-missing-generation", tenant, "2", 1, false},
		{"read-missing-cascade", tenant, "1", 20001, false},
	} {
		id := fmt.Sprintf("%021dA", test.ordinal)
		cases = append(cases, queryCase{name: test.name, sql: readSQL, tenant: test.tenant, cascade: id, generation: test.generation,
			args: []any{test.tenant, id, test.generation}, read: true, present: test.present, revision: 1, count: 16, after: "session-000016"})
	}
	cases = append(cases,
		queryCase{name: "insert-first-prefix", sql: insertSQL, tenant: "cache-effect-plan-b", cascade: newCascade, generation: "1",
			args: []any{"cache-effect-plan-b", newCascade, "1", projection, int64(1), "session-000032", int64(32), false}, changed: 1, present: true, revision: 1, count: 32, after: "session-000032"},
		queryCase{name: "insert-empty-exhausted", sql: insertSQL, tenant: "cache-effect-plan-b", cascade: newCascade, generation: "1",
			args: []any{"cache-effect-plan-b", newCascade, "1", projection, int64(1), "", int64(0), true}, changed: 1, present: true, revision: 1, exhausted: true},
		queryCase{name: "insert-existing-conflict", sql: insertSQL, tenant: tenant, cascade: cascade, generation: "1",
			args: []any{tenant, cascade, "1", projection, int64(1), "session-000032", int64(32), false}, present: true, revision: 1, count: 16, after: "session-000016"},
	)
	advanceArgs := []any{tenant, cascade, "1", projection, int64(2), "session-000032", int64(32), false, int64(1), "session-000016", int64(16)}
	cases = append(cases, queryCase{name: "cas-exact-hit", sql: advanceSQL, tenant: tenant, cascade: cascade, generation: "1",
		args: advanceArgs, changed: 1, present: true, revision: 2, count: 32, after: "session-000032"})
	for _, miss := range []struct {
		name  string
		index int
		value any
	}{
		{"cas-stale-revision", 8, int64(2)},
		{"cas-stale-cursor", 9, "session-000015"},
		{"cas-stale-count", 10, int64(15)},
		{"cas-other-projection", 3, bytes.Repeat([]byte{0x63}, 32)},
		{"cas-other-generation", 2, "2"},
		{"cas-other-tenant", 0, "cache-effect-plan-b"},
	} {
		args := append([]any(nil), advanceArgs...)
		args[miss.index] = miss.value
		cases = append(cases, queryCase{name: miss.name, sql: advanceSQL, tenant: tenant, cascade: cascade, generation: "1",
			args: args, present: true, revision: 1, count: 16, after: "session-000016"})
	}
	exhaustedCascade := fmt.Sprintf("%021dA", 2)
	exhaustedArgs := append([]any(nil), advanceArgs...)
	exhaustedArgs[1] = exhaustedCascade
	cases = append(cases, queryCase{name: "cas-exhausted", sql: advanceSQL, tenant: tenant, cascade: exhaustedCascade, generation: "1",
		args: exhaustedArgs, present: true, revision: 1, count: 16, after: "session-000016", exhausted: true})
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback confirmed-prefix query sample", err)
						}
					}()
					if !test.read {
						if _, err := tx.Exec(ctx, `SAVEPOINT prefix_plan_trial`); err != nil {
							t.Fatal(err)
						}
					}
					plan := explainSSOPreAuthPointSample(t, ctx, tx, test.sql, test.args, sample)
					var scans int
					var inspect func(ssoPreAuthDispositionQueryPlan)
					inspect = func(node ssoPreAuthDispositionQueryPlan) {
						if node.Relation == "user_anonymize_cache_progress" && node.NodeType != "ModifyTable" {
							scans++
							examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
							keyed := node.Index == "user_anonymize_cache_progress_pkey" && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "cascade_id") && strings.Contains(node.IndexCondition, "generation")
							if !keyed || node.ActualLoops != 1 || examined > 1 {
								t.Fatal("confirmed-prefix lookup or CAS exceeded an exact indexed row")
							}
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plan)
					if test.read {
						want := 0.0
						if test.present {
							want = 1
						}
						if scans != 1 || plan.ActualRows*plan.ActualLoops != want {
							t.Fatal("confirmed-prefix read returned an unexpected scoped row")
						}
					} else {
						if test.sql == advanceSQL && scans != 1 {
							t.Fatal("confirmed-prefix CAS lost the exact primary-key probe")
						}
						if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT prefix_plan_trial`); err != nil {
							t.Fatal("restore progress before actual mutation", err)
						}
						tag, err := tx.Exec(ctx, test.sql, test.args...)
						if err != nil || tag.RowsAffected() != test.changed {
							t.Fatal("confirmed-prefix actual mutation changed the wrong number of rows", tag.RowsAffected(), err)
						}
					}
					var stored storedSessionCacheInvalidationProgress
					err = tx.QueryRow(ctx, readSQL, test.tenant, test.cascade, test.generation).Scan(&stored.projection, &stored.revision, &stored.after, &stored.count, &stored.exhausted)
					if !test.present {
						if err != pgx.ErrNoRows {
							t.Fatal("absent scoped progress became a stored prefix", err)
						}
						return
					}
					if err != nil || !bytes.Equal(stored.projection, projection) || stored.revision != test.revision || stored.after != test.after || stored.count != test.count || stored.exhausted != test.exhausted {
						t.Fatal("confirmed-prefix query changed the original projection or exact prefix", err)
					}
				}()
			}
		})
	}
}
