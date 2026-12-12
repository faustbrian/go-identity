//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Reuse the native origin fixture's real schemas, installed index and original
// journal template. This small rollback-owned corpus measures only the changed
// combined query; native admission and genuine erasure remain separate proof.
func probePhoneResetRequestOriginProjectionPlans(t *testing.T, ctx context.Context, pool *database.Pool, scope kernel.UserAnonymizeCascadeScope, template []byte) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s';
WITH corpus AS (
 SELECT n,decode('f4'||lpad(to_hex(n),30,'0'),'hex') AS command,
 CASE WHEN n<=4096 THEN $1 ELSE 'phone-origin-plan-sparse' END AS tenant FROM generate_series(1,8192) n
), claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command,tenant,'identity.phone.password-reset-request',fingerprint,fingerprint_key_version,safe_fields
 FROM corpus CROSS JOIN identity.identity_command_id_claims original WHERE original.command_id=$3
 RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at,
 preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext)
 SELECT c.command_id,c.tenant_id,c.purpose,'committed',3,3,c.command_id,now(),now(),now(),now(),decode('a0','hex'),1,'committed',decode('a0','hex'),now(),
 CASE WHEN n%2=1 THEN 2 END,CASE WHEN n%2=1 THEN 2 END,CASE WHEN n%2=1 THEN 2 END,CASE WHEN n%2=1 THEN decode('a0','hex') END
 FROM claims c JOIN corpus d ON d.command=c.command_id;
INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses,state,
 origin_command_id,origin_fingerprint,origin_generation,subject_id,signed_issued_at,signed_not_before,signing_key_id,payload_digest,created_at)
 SELECT c.tenant_id,'identity.phone.password-reset-complete',1,sha256(c.command_id),'phone-origin-plan-'||n,decode(repeat('02',32),'hex'),date_trunc('second',now())+interval '1 hour',1,
 CASE WHEN n%2=0 THEN 'expired' ELSE 'issued' END,translate(rtrim(encode(c.command_id,'base64'),'='),'+/','-_'),k.fingerprint,c.generation,
 CASE WHEN n<=4096 OR n IN (4097,8192) THEN $2 ELSE 'phone-origin-plan-sibling-'||n END,
 date_trunc('second',now()),date_trunc('second',now()),'fixture-key',decode(repeat('03',32),'hex'),date_trunc('second',now())
 FROM generate_series(1,8192) n JOIN identity.commands c ON c.command_id=decode('f4'||lpad(to_hex(n),30,'0'),'hex')
 JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id);
ANALYZE public.capability_identity_one_use; ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims;`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID), template); err != nil {
		t.Fatal("populate rollback-owned combined origin projection context", err)
	}
	var engine, indexes string
	var commands, claims, grants int
	if err := tx.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes WHERE (schemaname,tablename) IN
 (('identity','commands'),('identity','identity_command_id_claims'),('public','capability_identity_one_use'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM public.capability_identity_one_use)`).Scan(&engine, &indexes, &commands, &claims, &grants); err != nil {
		t.Fatal("observe populated combined query context", err)
	}
	t.Logf("engine=%s indexes=%s commands=%d claims=%d grants=%d added=8192 dense_target=4096 sparse_target=2 sparse_siblings=4094 retained_output=half; exact combined query, normal unforced planner", engine, indexes, commands, claims, grants)
	statement, err := tx.Conn().Prepare(ctx, "", userAnonymizePhoneResetRequestOriginsSQL)
	if err != nil || !reflect.DeepEqual(statement.ParamOIDs, []uint32{pgtype.TextOID, pgtype.TextOID, pgtype.TextOID, pgtype.Int8OID}) {
		t.Fatal("combined projection did not retain native text/text/text/limit bindings", err)
	}
	var deep, tail string
	if err := tx.QueryRow(ctx, `SELECT
 (SELECT origin_command_id FROM public.capability_identity_one_use WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.phone.password-reset-complete' ORDER BY origin_command_id OFFSET 2047 LIMIT 1),
 (SELECT max(origin_command_id) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.phone.password-reset-complete')`,
		string(scope.TenantID), string(scope.UserID)).Scan(&deep, &tail); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		name, tenant, subject, cursor string
		fetch                         int32
		rows                          int
	}{
		{"dense-mixed-first", string(scope.TenantID), string(scope.UserID), "", 33, 33},
		{"dense-minimum-window", string(scope.TenantID), string(scope.UserID), "", 2, 2},
		{"dense-mixed-deep", string(scope.TenantID), string(scope.UserID), deep, 33, 33},
		{"dense-exhausted", string(scope.TenantID), string(scope.UserID), tail, 33, 0},
		{"sparse-mixed", "phone-origin-plan-sparse", string(scope.UserID), "", 33, 2},
		{"absent-subject", string(scope.TenantID), "phone-origin-plan-absent", "", 33, 0},
	} {
		t.Run("combined-origin-plan/"+variant.name, func(t *testing.T) {
			args := []any{variant.tenant, variant.subject, variant.cursor, variant.fetch}
			for sample := range 4 {
				started := time.Now()
				rows, err := tx.Query(ctx, userAnonymizePhoneResetRequestOriginsSQL, args...)
				if err != nil {
					t.Fatal(err)
				}
				count, retainedCount := 0, 0
				for rows.Next() {
					var origin string
					var exact, retained bool
					if err := rows.Scan(&origin, &exact, &retained); err != nil || !exact {
						rows.Close()
						t.Fatal("combined projection changed exact original metadata results", err)
					}
					count++
					if retained {
						retainedCount++
					}
				}
				if err := rows.Err(); err != nil || count != variant.rows {
					t.Fatal("combined projection returned incorrect bounded count", count, err)
				}
				if count > 1 && (retainedCount == 0 || retainedCount == count) {
					t.Fatal("representative combined window lost its retained/no-output mixture", retainedCount, count)
				}
				elapsed := time.Since(started)
				var wire []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizePhoneResetRequestOriginsSQL, args...).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []struct {
					Plan      resetRequestOutputQueryPlan
					Execution float64 `json:"Execution Time"`
					Planning  float64 `json:"Planning Time"`
				}
				if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 || plans[0].Plan.ActualRows != float64(variant.rows) {
					t.Fatal("decode exact combined origin plan")
				}
				assertPhoneResetRequestOriginProjectionPlan(t, plans[0].Plan, variant.fetch)
				if sample > 0 {
					t.Logf("case=%s warm_sample=%d Go_bindings=string,string,string,int32 native_OIDs=%v fetch=%d returned=%d retained=%d direct_query=%s server_ms=%g planning_ms=%g plan=%s", variant.name, sample, statement.ParamOIDs, variant.fetch, count, retainedCount, elapsed, plans[0].Execution, plans[0].Planning, wire)
				}
			}
		})
	}
	t.Log("New combined-query incremental cost; one discarded warmup and three warm samples, setup/acquisition excluded. Existing Capability range and kernel point evidence carry unchanged access primitives; this run measures the actual materialization/LATERAL composition. No cold-cache, concurrency, commit/durability or production-throughput claim; opaque corpus rows are not genuine phone issuance.")
}

func assertPhoneResetRequestOriginProjectionPlan(t *testing.T, root resetRequestOutputQueryPlan, fetch int32) {
	t.Helper()
	grantSeek := false
	var inspect func(resetRequestOutputQueryPlan)
	inspect = func(node resetRequestOutputQueryPlan) {
		if node.Relation != "" {
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			switch node.Relation {
			case "capability_identity_one_use":
				keyed := node.IndexName == "capability_identity_one_use_phone_password_reset_origin_idx" && strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "subject_id") && strings.Contains(node.IndexCond, "origin_command_id >")
				if !indexed || !keyed || node.ActualLoops > 1 || node.ActualRows+node.Removed > float64(fetch) {
					t.Error("combined query escaped its bounded native candidate seek", node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
				}
				grantSeek = grantSeek || keyed
			case "commands", "identity_command_id_claims":
				keyed := strings.Contains(node.IndexCond, "command_id")
				if node.Relation == "commands" {
					keyed = keyed && strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "purpose")
				}
				if !indexed || !keyed || node.ActualLoops > float64(fetch) || node.ActualRows+node.Removed > 1 {
					t.Error("combined query escaped exact original metadata points", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
				}
			default:
				t.Error("combined origin query introduced an unrelated relation scan", node.Relation)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !grantSeek || root.SharedHit+root.SharedRead > float64(fetch)*16+128 {
		t.Error("combined origin query lacks bounded range/point composition", grantSeek, root.SharedHit, root.SharedRead)
	}
}
