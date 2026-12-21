//go:build integration

package postgres

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Query-only ordinary notice rows retain the actual schema, keys and indexes.
// Dummy custody bytes are never decrypted or sent and confer no authority.
func TestNotificationSelectedProjectionAtScale(t *testing.T) {
	ctx, pool := intentDatabase(t)
	if _, err := pool.Exec(ctx, attemptSchemaSQL+receiptSchemaSQL+reconciliationSchemaSQL+notificationRetrySchemaSQL); err != nil {
		t.Fatal(err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `CREATE TEMP TABLE notification_plan AS
 SELECT CASE WHEN n<=10000 THEN 'notice-dense' ELSE 'notice-sparse' END AS tenant,
 sha256(convert_to('ordinary-notice-plan:'||n,'UTF8')) AS digest,
 CASE WHEN n%2=0 THEN 'retry-wait' ELSE 'outcome-unknown' END AS state
 FROM generate_series(1,10020) n;
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT substring(digest FROM 1 FOR 16),tenant,'identity.delivery.enqueue',digest,1,decode('01','hex') FROM notification_plan;
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT substring(digest FROM 1 FOR 16),tenant,'identity.delivery.enqueue' FROM notification_plan;
 INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,
 purpose,subject_id,template_id,template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,
 no_op,binding_aad,envelope_key_id,ciphertext,state,expires_at)
 SELECT 'test',tenant,encode(digest,'hex'),'identity.delivery.enqueue',substring(digest FROM 1 FOR 16),0,
 'notification','ordinary-user','notice',1,'test-provider',1,1,digest,1,false,decode('01','hex'),
 'ordinary-plan-envelope',decode(repeat('01',384),'hex'),state,'2099-01-01T00:00:00Z' FROM notification_plan;
 INSERT INTO identity.delivery_processing(deployment,tenant_id,effect_id,generation,attempt_number,policy_digest)
 SELECT 'test',tenant,encode(digest,'hex'),1,1,digest FROM notification_plan;
 INSERT INTO identity.delivery_attempt_history(deployment,tenant_id,effect_id,generation,attempt_number,worker,started_at,lease_until,outcome,completed_at)
 SELECT 'test',tenant,encode(digest,'hex'),1,1,'notice-worker',clock_timestamp()-INTERVAL '2 seconds',clock_timestamp(),8,clock_timestamp() FROM notification_plan;
 INSERT INTO identity.delivery_receipts(deployment,tenant_id,provider,event_digest,evidence_digest,effect_id,generation,result_state,advanced)
 SELECT 'test',tenant,'test-provider',digest,digest,encode(digest,'hex'),1,9,true FROM notification_plan WHERE state='retry-wait';
 INSERT INTO identity.delivery_reconciliation_checkpoints(deployment,tenant_id,effect_id,generation,step,provider,event_digest,before_digest,after_digest,retry_not_before)
 SELECT 'test',tenant,encode(digest,'hex'),1,1,'test-provider',digest,digest,digest,clock_timestamp()-INTERVAL '1 second' FROM notification_plan WHERE state='retry-wait';
 ANALYZE identity.delivery_intents; ANALYZE identity.delivery_processing; ANALYZE identity.delivery_reconciliation_checkpoints`); err != nil {
		t.Fatal("seed schema-real ordinary notice query corpus", err)
	}
	var engine, indexes string
	var dense, sparse int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename IN ('delivery_intents','delivery_processing','delivery_reconciliation_checkpoints')),
 (SELECT count(*) FROM identity.delivery_intents WHERE tenant_id='notice-dense'),
 (SELECT count(*) FROM identity.delivery_intents WHERE tenant_id='notice-sparse')`).Scan(&engine, &indexes, &dense, &sparse); err != nil || dense != 10000 || sparse != 20 {
		t.Fatal("ordinary notice plan context", err)
	}
	t.Logf("engine=%s; dense=%d sparse=%d; key types deployment/tenant/effect=text, provider/policy=numeric, generation=int8; indexes=%s", engine, dense, sparse, indexes)
	baseline := strings.Replace(notificationResubmitSQL, ",i.state\nFROM", "\nFROM", 1)
	if baseline == notificationResubmitSQL {
		t.Fatal("baseline must be the original projection")
	}
	for _, target := range []struct {
		name, tenant, suffix string
		rows                 float64
	}{
		{"dense-retry", "notice-dense", "2", 1},
		{"dense-unknown", "notice-dense", "3", 1},
		{"sparse-retry", "notice-sparse", "10002", 1},
		{"missing-effect", "notice-dense", "missing", 0},
		{"missing-tenant", "notice-missing", "2", 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			digest := sha256.Sum256([]byte("ordinary-notice-plan:" + target.suffix))
			args := []any{"test", target.tenant, hex.EncodeToString(digest[:]), "1", "1", int64(1)}
			for _, query := range []struct{ name, sql string }{{"baseline", baseline}, {"selected-projection", notificationResubmitSQL}} {
				description, bindings := queuedPayloadPlanBindings(t, ctx, conn.Conn(), query.sql, args)
				var samples []time.Duration
				for sample := range 4 {
					tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
					start := time.Now()
					rows := pgx.RowsFromResultReader(conn.Conn().TypeMap(), tx.Conn().PgConn().ExecParams(ctx, query.sql, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil))
					count := 0
					for rows.Next() {
						if _, err := rows.Values(); err != nil {
							rows.Close()
							t.Fatal(err)
						}
						count++
					}
					readErr := rows.Err()
					rows.Close()
					elapsed := time.Since(start)
					rollbackQueuedPayloadPlanSample(t, tx)
					if readErr != nil || float64(count) != target.rows {
						t.Fatal("ordinary notice query cardinality", count, readErr)
					}
					if sample != 0 {
						samples = append(samples, elapsed)
					}
				}
				tx := beginQueuedPayloadPlanSample(t, ctx, conn.Conn())
				plan, wire := explainQueuedPayloadPlan(t, ctx, tx, query.sql, description, bindings)
				rollbackQueuedPayloadPlanSample(t, tx)
				blocks := plan.Plan.SharedHitBlocks + plan.Plan.SharedReadBlocks
				if plan.Plan.ActualRows != target.rows || blocks > 32 || strings.Contains(string(wire), `"Node Type": "Seq Scan"`) {
					t.Fatal("ordinary notice point access exceeded bound", string(wire))
				}
				t.Logf("%s; exact SQL=%s; binding OIDs=%v formats=%v; warm client=%v; server=%gms shared blocks=%g; plan=%s", query.name, query.sql, description.ParamOIDs, bindings.ParamFormats, samples, plan.ExecutionTime, blocks, wire)
			}
		})
	}
	t.Log("Only one added text projection; no extra owning-operation statement or predicate. Unforced warm point plans, one reserved connection, no concurrent writers; samples exclude transaction setup and rollback. Complete processing, cold caches, contention, production throughput and provider delivery are not measured.")
}
