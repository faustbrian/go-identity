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

func TestUserAnonymizeMFAOTPInputPageQueryAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	history, err := (UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 190}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,subject,'active',1 FROM (VALUES('otp-page-plan-a'),('otp-page-plan-b')) tenants(tenant)
 CROSS JOIN (VALUES('dense'),('sparse'),('neighbor')) users(subject);
 INSERT INTO session_store.session_issuances(tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest)
 SELECT CASE WHEN g<=49900 THEN 'otp-page-plan-a' ELSE 'otp-page-plan-b' END,
 decode(lpad(to_hex(g),32,'0'),'hex'),'identity.session.issue',
 CASE WHEN g<=48000 OR g>49900 THEN 'dense' WHEN g<=48003 THEN 'sparse' ELSE 'neighbor' END,
 'session-'||lpad(g::text,6,'0'),'family-'||g::text,
 sha256(convert_to('binding-'||g::text,'UTF8')),sha256(convert_to('record-'||g::text,'UTF8')) FROM generate_series(1,50000) g;
 ANALYZE session_store.session_issuances`); err != nil {
		t.Fatal("seed analyzed native-width dense, sparse and foreign receipt history", err)
	}
	var engine, columns, indexes string
	var rows, indexBytes, heapBytes int64
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='session_store' AND table_name='session_issuances'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='session_store' AND tablename='session_issuances'),
 count(*),pg_relation_size('session_store.session_issuances_subject_order'),pg_relation_size('session_store.session_issuances') FROM session_store.session_issuances`).Scan(&engine, &columns, &indexes, &rows, &indexBytes, &heapBytes); err != nil || rows != 50000 {
		t.Fatal("measure representative receipt context", err)
	}
	t.Logf("engine=%s columns=%s indexes=%s rows=%d dense=48000 sparse=3 neighbor=1897 foreign_same_subject=100 index_bytes=%d heap_bytes=%d", engine, columns, indexes, rows, indexBytes, heapBytes)
	t.Log("New query has no predecessor. Exact production SQL, native binary string/string/string/int32 bindings, OIDs 25/25/25/23, unforced planner, analyzed 50,000-row corpus, one discarded warmup and three warm serial samples per case. Read-only samples roll back. Setup and verification excluded; client time includes EXPLAIN transfer. This measures all-purpose receipt selection only, not authentic OTP completion, kernel eraser point queries, full-page commit latency, cold cache, contention, production distributions or throughput. Native kernel point erasure has separate proof; a page invokes it at most 64 times.")
	query := mfaOTPInputReceiptPageSQL("session_store")
	for _, test := range []struct {
		name, tenant, user, after string
		limit                     int32
		first, count              int
	}{
		{"dense-one", "otp-page-plan-a", "dense", "", 2, 1, 2},
		{"dense-max", "otp-page-plan-a", "dense", "", 65, 1, 65},
		{"dense-late", "otp-page-plan-a", "dense", "session-042000", 65, 42001, 65},
		{"dense-tail", "otp-page-plan-a", "dense", "session-047980", 65, 47981, 20},
		{"dense-exhausted", "otp-page-plan-a", "dense", "session-048000", 65, 0, 0},
		{"sparse", "otp-page-plan-a", "sparse", "", 65, 48001, 3},
		{"sparse-after", "otp-page-plan-a", "sparse", "session-048001", 65, 48002, 2},
		{"foreign", "otp-page-plan-b", "dense", "", 65, 49901, 65},
		{"absent-subject", "otp-page-plan-a", "absent", "", 65, 0, 0},
		{"absent-tenant", "absent", "dense", "", 65, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.user, test.after, test.limit}
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error(err)
						}
					}()
					started := time.Now()
					rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query, args...)
					if err != nil {
						t.Fatal(err)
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
						t.Fatal("decode exact receipt page plan", err)
					}
					var scans int
					var inspect func(adminRevokePairQueryPlan)
					inspect = func(node adminRevokePairQueryPlan) {
						missingTenant := test.name == "absent-tenant"
						emptySort := missingTenant && node.NodeType == "Sort" && node.ActualRows == 0
						if strings.Contains(node.NodeType, "Seq Scan") || strings.Contains(node.NodeType, "Bitmap") || (strings.Contains(node.NodeType, "Sort") && !emptySort) {
							t.Fatalf("receipt query lost bounded index landing: %s", encoded)
						}
						if node.Relation == "session_issuances" {
							scans++
							examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
							subjectIndex := node.Index == "session_issuances_subject_order" && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "user_id") && strings.Contains(node.IndexCondition, "session_id")
							emptyTenantIndex := missingTenant && node.Index == "session_issuances_tenant_id_session_id_key" && examined == 0
							if (!subjectIndex && !emptyTenantIndex) || node.ActualLoops != 1 || examined != float64(test.count) {
								t.Fatalf("page examined beyond selected all-purpose prefix: %s", encoded)
							}
						}
						for _, child := range node.Plans {
							inspect(child)
						}
					}
					inspect(plans[0].Plan)
					if scans != 1 || plans[0].Plan.ActualRows != float64(test.count) || plans[0].Plan.SharedHitBlocks+plans[0].Plan.SharedReadBlocks > 256 {
						t.Fatalf("receipt page exceeded bounded row/buffer work: %s", encoded)
					}
					rows, err = accountSetWorkPlanQuery(ctx, tx, query, args...)
					if err != nil {
						t.Fatal(err)
					}
					count := 0
					for rows.Next() {
						var id, purpose string
						var command []byte
						if err := rows.Scan(&id, &purpose, &command); err != nil {
							rows.Close()
							t.Fatal(err)
						}
						if id != fmt.Sprintf("session-%06d", test.first+count) || purpose != "identity.session.issue" || len(command) != 16 {
							rows.Close()
							t.Fatal("receipt query crossed exact tenant, subject or cursor")
						}
						count++
					}
					iterationErr := rows.Err()
					rows.Close()
					if iterationErr != nil || count != test.count {
						t.Fatal("bounded receipt cardinality changed", count, iterationErr)
					}
					if sample > 0 {
						t.Logf("sample=%d SQL=%s returned=%d server_ms=%g client_explain=%s shared_hits=%g shared_reads=%g", sample, query, count, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHitBlocks, plans[0].Plan.SharedReadBlocks)
					}
				}()
			}
		})
	}
}
