//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The native custody fixture calls this after committing original #1's input
// disposition. Original #7 remains eligible under the supplied admission.
func probeUserAnonymizePasswordChangeInputPlans(t *testing.T, ctx context.Context, pool *database.Pool, scope UserAnonymizeCascadeScope, selection UserAnonymizePasswordChangeInputSelection) {
	t.Helper()
	if _, err := pool.Raw().Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('03'||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN n<=3960 THEN $1 ELSE 'input-plan-sparse' END,
 'identity.password.change',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,4000) n RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext)
SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),
 1,'committed',decode('a0','hex'),now(),decode('a0','hex'),2,1,1,decode(repeat('5a',64),'hex') FROM claims;
INSERT INTO identity_password.replacements
 (tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
SELECT CASE WHEN n<=3960 THEN $1 ELSE 'input-plan-sparse' END,
 decode('03'||lpad(to_hex(n),30,'0'),'hex'),'identity.password.change',
 CASE WHEN n<=3960 THEN $2 ELSE 'input-plan-user' END,'plan-password',1,2,decode(repeat('03',32),'hex')
 FROM generate_series(1,4000) n;
INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
SELECT 'password-change-input-fixture',CASE WHEN n<=3960 THEN $1 ELSE 'input-plan-sparse' END,
 CASE WHEN n<=3960 THEN $2 ELSE 'input-plan-user' END,'user','POST','identity.password.change',
 decode('03'||lpad(to_hex(n),62,'0'),'hex'),decode('03'||lpad(to_hex(n),30,'0'),'hex'),
 decode(repeat('01',32),'hex'),1,decode('a0','hex'),decode(repeat('06',32),'hex'),decode(repeat('07',64),'hex')
 FROM generate_series(1,4000) n;
ANALYZE identity.request_key_mappings; ANALYZE identity_password.replacements; ANALYZE identity.commands;`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("populate unrelated native keyed changes for exact input point plans", err)
	}
	var engine, columns, indexes string
	var mappings, replacements, commands int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE (table_schema,table_name) IN (('identity','request_key_mappings'),('identity','commands'),('identity_password','replacements'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','request_key_mappings'),('identity','commands'),('identity_password','replacements'))),
 (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity_password.replacements),
 (SELECT count(*) FROM identity.commands)`).Scan(&engine, &columns, &indexes, &mappings, &replacements, &commands); err != nil || mappings != 4007 || replacements != 4006 || commands != 4008 {
		t.Fatal("unexpected populated original-key input query corpus", mappings, replacements, commands, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; mappings=%d replacements=%d commands=%d added_dense_same_subject_changes=3960 added_sparse_tenant_changes=40 opaque_input_bytes=64 opaque_output_bytes=64", engine, columns, indexes, mappings, replacements, commands)
	t.Log("New statements, no predecessor. Native binary text/bytea bindings and unforced planner. One discarded warmup and three warm samples per case. Setup/pool acquisition excluded; actual eligible update includes the installed trigger after native admission and always rolls back. EXPLAIN does not expose the trigger's internal plans. No genuine cryptographic input, cold-cache, concurrency, commit/durability, full erasure-operation latency or production-throughput claim.")

	originalKey := func(ordinal byte) []byte {
		key := make([]byte, 16)
		key[0], key[15] = 1, ordinal
		return key
	}
	syntheticKey := func(ordinal uint64) []byte {
		key := make([]byte, 16)
		key[0] = 3
		binary.BigEndian.PutUint64(key[8:], ordinal)
		return key
	}
	type nativeQuerier interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}
	originalMappings := func(t *testing.T, q nativeQuerier) string {
		t.Helper()
		var value string
		if err := q.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(m) ORDER BY command_id)::text
 FROM identity.request_key_mappings m WHERE get_byte(command_id,0)=1`).Scan(&value); err != nil {
			t.Fatal("read original fixture mappings", err)
		}
		return value
	}
	before := originalMappings(t, pool.Raw())
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	codecs := pgtype.NewMap()
	explain := func(t *testing.T, tx pgx.Tx, sql string, values [][]byte, oids []uint32, formats []int16) (scimStandaloneMappingPlan, time.Duration) {
		t.Helper()
		started := time.Now()
		rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
			"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil))
		wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
		elapsed := time.Since(started)
		var plans []scimStandaloneMappingPlan
		if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
			t.Fatal("decode native original-key input point plan", err)
		}
		return plans[0], elapsed
	}
	for _, variant := range []struct {
		name, tenant, user string
		key                []byte
		matched, erased    bool
	}{
		{"dense-fresh", string(scope.TenantID), string(scope.UserID), originalKey(7), true, false},
		{"dense-retained-marker", string(scope.TenantID), string(scope.UserID), originalKey(1), true, true},
		{"sparse-fresh", "input-plan-sparse", "input-plan-user", syntheticKey(4000), true, false},
		{"missing-command", string(scope.TenantID), string(scope.UserID), syntheticKey(5000), false, false},
		{"wrong-subject", string(scope.TenantID), "other-user", originalKey(7), false, false},
		{"wrong-tenant", "input-plan-sparse", string(scope.UserID), originalKey(7), false, false},
	} {
		t.Run("input-point-plan-read/"+variant.name, func(t *testing.T) {
			values, oids, formats, err := encodeWorkParameters(codecs, []any{variant.tenant, variant.key, variant.user})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("SQL=%s Go bindings=string,[]byte,string OIDs=%v binary_format=1", lockUserAnonymizePasswordChangeInputSQL, oids)
			for sample := range 4 {
				tx := begin(t)
				plan, explainElapsed := explain(t, tx, lockUserAnonymizePasswordChangeInputSQL, values, oids, formats)
				assertPasswordChangeInputPointPlan(t, plan.Plan, true)
				want := 0
				if variant.matched {
					want = 1
				}
				if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(want) {
					t.Fatal("original-key input read selected another command, subject or tenant")
				}
				started := time.Now()
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, lockUserAnonymizePasswordChangeInputSQL, values, oids, formats, nil))
				selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (bool, error) {
					var committed, prepared, ciphertext bool
					var marker []byte
					if err := row.Scan(&committed, &prepared, &ciphertext, &marker); err != nil {
						return false, err
					}
					return committed && prepared && ciphertext != variant.erased && (len(marker) != 0) == variant.erased, nil
				})
				queryElapsed := time.Since(started)
				if err != nil || len(selected) != want || want == 1 && !selected[0] {
					t.Fatal("original-key input read returned inconsistent retained custody", err)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				if sample > 0 {
					t.Logf("warm_sample=%d matched=%d server_ms=%g client_explain=%s actual_query_client=%s root_shared_hit=%g root_shared_read=%g", sample, want, plan.ExecutionTime, explainElapsed, queryElapsed, plan.Plan.SharedHits, plan.Plan.SharedReads)
				}
			}
		})
	}
	for _, variant := range []struct {
		name, tenant string
		key          []byte
		changed      int64
	}{
		{"eligible-original", string(scope.TenantID), originalKey(7), 1},
		{"missing-command", string(scope.TenantID), syntheticKey(5000), 0},
		{"wrong-tenant", "input-plan-sparse", originalKey(7), 0},
	} {
		t.Run("input-point-plan-update/"+variant.name, func(t *testing.T) {
			for sample := range 4 {
				tx := begin(t)
				admitted, err := LockUserAnonymizeConsumerAdmission(ctx, tx, scope, UserAnonymizeConsumerSelection{
					ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
				})
				if err != nil || admitted.Held {
					t.Fatal("lock original native admission before input plan update", err)
				}
				marker, err := base64.RawURLEncoding.DecodeString(string(admitted.CommandID))
				if err != nil || len(marker) != 16 {
					t.Fatal("decode admitted original anonymization marker", err)
				}
				values, oids, formats, err := encodeWorkParameters(codecs, []any{variant.tenant, variant.key, marker})
				if err != nil {
					t.Fatal(err)
				}
				if sample == 0 {
					t.Logf("SQL=%s Go bindings=string,[]byte,[]byte OIDs=%v binary_format=1", eraseUserAnonymizePasswordChangeInputSQL, oids)
				}
				if _, err := tx.Exec(ctx, `SAVEPOINT input_point_trial`); err != nil {
					t.Fatal(err)
				}
				plan, explainElapsed := explain(t, tx, eraseUserAnonymizePasswordChangeInputSQL, values, oids, formats)
				assertPasswordChangeInputPointPlan(t, plan.Plan, false)
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT input_point_trial`); err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				tag, err := tx.Conn().PgConn().ExecParams(ctx, eraseUserAnonymizePasswordChangeInputSQL, values, oids, formats, nil).Close()
				queryElapsed := time.Since(started)
				if err != nil || tag.RowsAffected() != variant.changed {
					t.Fatal("native guarded input update changed the wrong number of original mappings", tag.RowsAffected(), err)
				}
				if variant.changed == 1 {
					var ciphertext, retained []byte
					if err := tx.QueryRow(ctx, `SELECT request_preparation_ciphertext,request_preparation_erased_by
 FROM identity.request_key_mappings WHERE command_id=$1`, variant.key).Scan(&ciphertext, &retained); err != nil || ciphertext != nil || !bytes.Equal(retained, marker) {
						t.Fatal("actual original input update lost its admitted marker", err)
					}
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				if originalMappings(t, pool.Raw()) != before {
					t.Fatal("rollback-isolated input point plan changed original fixture mappings")
				}
				if sample > 0 {
					t.Logf("warm_sample=%d changed=%d server_ms=%g client_explain=%s actual_guarded_update_client=%s root_shared_hit=%g root_shared_read=%g", sample, variant.changed, plan.ExecutionTime, explainElapsed, queryElapsed, plan.Plan.SharedHits, plan.Plan.SharedReads)
				}
			}
		})
	}
}

func assertPasswordChangeInputPointPlan(t *testing.T, root scimStandaloneMappingPlanNode, read bool) {
	t.Helper()
	seen := make(map[string]bool)
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			seen[node.Relation] = true
			keyed := strings.Contains(node.IndexCond, "command_id")
			switch node.Relation {
			case "request_key_mappings":
				keyed = keyed && node.IndexName == "request_key_mappings_command_id_key"
			case "replacements":
				keyed = keyed && node.IndexName == "replacements_pkey" && strings.Contains(node.IndexCond, "tenant_id")
			case "commands":
				keyed = keyed && node.IndexName == "commands_pkey" && strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "purpose")
			default:
				t.Errorf("unexpected visible input point-query relation %s", node.Relation)
			}
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			if !indexed || !keyed || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("input point-query work escaped exact keys: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !seen["request_key_mappings"] || read && (!seen["commands"] || !seen["replacements"]) {
		t.Error("input point query lost its unique mapping, native replacement or journal probe")
	}
	if root.SharedHits+root.SharedReads > 128 {
		t.Error("input point query exceeded 128 root shared-buffer accesses")
	}
}
