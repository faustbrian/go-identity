//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The native custody fixture supplies one fresh eligible reset completion after
// its snapshot-sensitive assertions. All measured mutations roll back; only the
// additional unrelated corpus remains in the fixture's disposable database.
type resetCompletionOutputPlanProfile struct {
	purpose, lockSQL, eraseSQL string
	fixtureKeyPrefix           byte
}

func probeUserAnonymizeResetCompletionOutputPlans(t *testing.T, ctx context.Context, pool *database.Pool, scope UserAnonymizeCascadeScope, commandID identity.CommandID, selection UserAnonymizePasswordResetCompletionOutputSelection, profile resetCompletionOutputPlanProfile) {
	t.Helper()
	key, err := base64.RawURLEncoding.DecodeString(string(commandID))
	if err != nil || len(key) != 16 {
		t.Fatal("decode original reset completion command", err)
	}
	if _, err := pool.Raw().Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex($4::integer),2,'0')||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN n<=3960 THEN $1 ELSE 'reset-output-plan-sparse' END,
 $3,decode(repeat('01',32),'hex'),1,decode('a0','hex')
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
SELECT CASE WHEN n<=3960 THEN $1 ELSE 'reset-output-plan-sparse' END,
 decode(lpad(to_hex($4::integer),2,'0')||lpad(to_hex(n),30,'0'),'hex'),$3,
 CASE WHEN n<=3960 THEN $2 ELSE 'reset-output-plan-user' END,'plan-password',1,2,decode(repeat('03',32),'hex')
 FROM generate_series(1,4000) n;
ANALYZE identity.commands; ANALYZE identity_password.replacements;
ANALYZE identity.users; ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers;`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID), profile.purpose, int32(profile.fixtureKeyPrefix)); err != nil {
		t.Fatal("populate unrelated reset completion point-query corpus", err)
	}
	var engine, columns, indexes string
	var commands, replacements, corpus int
	// Count only the fixture's own keys: prefix byte, zero padding, then the
	// ordinal. A random original command ID can share the prefix byte.
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE (table_schema,table_name) IN (('identity','commands'),('identity_password','replacements'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','commands'),('identity_password','replacements'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity_password.replacements),
 (SELECT count(*) FROM identity_password.replacements WHERE get_byte(command_id,0)=$1
  AND substring(command_id FROM 2 FOR 13)=decode(repeat('00',13),'hex'))`, int32(profile.fixtureKeyPrefix)).
		Scan(&engine, &columns, &indexes, &commands, &replacements, &corpus); err != nil || corpus != 4000 {
		t.Fatal("unexpected populated reset completion query corpus", corpus, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; commands=%d replacements=%d added_dense_same_subject_resets=3960 added_sparse_tenant_resets=40 opaque_output_bytes=64 preparation_profile=2", engine, columns, indexes, commands, replacements)
	t.Log("New statements, no predecessor. Native binary text/bytea bindings and unforced planner. One discarded warmup and three warm rollback-isolated samples per case. Setup/pool acquisition excluded; the eligible update includes the installed trigger after native admission. EXPLAIN does not expose the trigger's internal plans. No genuine password replay, cold-cache, concurrency, commit/durability, full erasure-operation latency or production-throughput claim.")

	syntheticKey := func(ordinal uint64) []byte {
		id := make([]byte, 16)
		id[0] = profile.fixtureKeyPrefix
		binary.BigEndian.PutUint64(id[8:], ordinal)
		return id
	}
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
	explain := func(t *testing.T, tx pgx.Tx, sql string, values [][]byte, oids []uint32, formats []int16, logPlan bool) (scimStandaloneMappingPlan, time.Duration) {
		t.Helper()
		started := time.Now()
		rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
			"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil))
		wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
		elapsed := time.Since(started)
		var plans []scimStandaloneMappingPlan
		if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
			t.Fatal("decode native reset completion point plan", err)
		}
		if logPlan {
			t.Logf("first_warm_plan=%s", wire)
		}
		return plans[0], elapsed
	}
	for _, variant := range []struct {
		name, tenant, user string
		key                []byte
		matched            bool
	}{
		{"dense-original", string(scope.TenantID), string(scope.UserID), key, true},
		{"sparse-original", "reset-output-plan-sparse", "reset-output-plan-user", syntheticKey(4000), true},
		{"missing-command", string(scope.TenantID), string(scope.UserID), syntheticKey(5000), false},
		{"wrong-subject", string(scope.TenantID), "reset-output-plan-other-user", key, false},
		{"wrong-tenant", "reset-output-plan-sparse", string(scope.UserID), key, false},
	} {
		t.Run("reset-output-point-read/"+variant.name, func(t *testing.T) {
			values, oids, formats, err := encodeWorkParameters(codecs, []any{variant.tenant, variant.key, variant.user})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("SQL=%s Go bindings=string,[]byte,string OIDs=%v binary_format=1", profile.lockSQL, oids)
			for sample := range 4 {
				tx := begin(t)
				plan, explainElapsed := explain(t, tx, profile.lockSQL, values, oids, formats, sample == 1)
				assertPasswordResetCompletionOutputPointPlan(t, plan.Plan, true)
				want := 0
				if variant.matched {
					want = 1
				}
				if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(want) {
					t.Fatal("exact reset output read selected another command, subject or tenant")
				}
				started := time.Now()
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, profile.lockSQL, values, oids, formats, nil))
				selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (bool, error) {
					var committed, output, plan bool
					var profile *int16
					var originalGeneration, outputGeneration, marker, markerGeneration *string
					if err := row.Scan(&committed, &output, &plan, &profile, &originalGeneration, &outputGeneration, &marker, &markerGeneration); err != nil {
						return false, err
					}
					return committed && output && plan && profile != nil && *profile == 2 && originalGeneration != nil && outputGeneration != nil && *originalGeneration == *outputGeneration && marker == nil && markerGeneration == nil, nil
				})
				queryElapsed := time.Since(started)
				if err != nil || len(selected) != want || want == 1 && !selected[0] {
					t.Fatal("exact reset output read returned inconsistent original custody", err)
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

	originalSnapshot := func(t *testing.T) string {
		t.Helper()
		var value string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(c),to_jsonb(r))::text
 FROM identity.commands c JOIN identity_password.replacements r USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.purpose=$3 AND c.command_id=$2`, string(scope.TenantID), key, profile.purpose).Scan(&value); err != nil {
			t.Fatal("snapshot original reset output before rollback-isolated updates", err)
		}
		return value
	}
	before := originalSnapshot(t)
	for _, variant := range []struct {
		name, tenant string
		key          []byte
		changed      int64
	}{
		{"eligible-original", string(scope.TenantID), key, 1},
		{"missing-command", string(scope.TenantID), syntheticKey(5000), 0},
		{"wrong-tenant", "reset-output-plan-sparse", key, 0},
	} {
		t.Run("reset-output-point-update/"+variant.name, func(t *testing.T) {
			generation := strconv.FormatUint(scope.Generation, 10)
			values, oids, formats, err := encodeWorkParameters(codecs, []any{variant.tenant, variant.key, string(scope.CascadeID), generation})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("SQL=%s Go bindings=string,[]byte,string,string OIDs=%v binary_format=1", profile.eraseSQL, oids)
			for sample := range 4 {
				tx := begin(t)
				admitted, err := LockUserAnonymizeConsumerAdmission(ctx, tx, scope, UserAnonymizeConsumerSelection{
					ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion,
				})
				if err != nil || admitted.Held {
					t.Fatal("lock original native admission before reset output plan update", err)
				}
				if _, err := tx.Exec(ctx, `SAVEPOINT reset_output_point_trial`); err != nil {
					t.Fatal(err)
				}
				plan, explainElapsed := explain(t, tx, profile.eraseSQL, values, oids, formats, sample == 1)
				assertPasswordResetCompletionOutputPointPlan(t, plan.Plan, false)
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT reset_output_point_trial`); err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				tag, err := tx.Conn().PgConn().ExecParams(ctx, profile.eraseSQL, values, oids, formats, nil).Close()
				queryElapsed := time.Since(started)
				if err != nil || tag.RowsAffected() != variant.changed {
					t.Fatal("native guarded reset output update changed the wrong number of originals", tag.RowsAffected(), err)
				}
				if variant.changed == 1 {
					var exact bool
					if err := tx.QueryRow(ctx, `SELECT preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND password_reset_output_erased_cascade_id=$3 AND password_reset_output_erased_generation=$4::text::numeric
 FROM identity.commands WHERE tenant_id=$1 AND purpose=$5 AND command_id=$2`,
						variant.tenant, variant.key, string(scope.CascadeID), generation, profile.purpose).Scan(&exact); err != nil || !exact {
						t.Fatal("actual original reset output update lost its exact admitted marker", err)
					}
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				if originalSnapshot(t) != before {
					t.Fatal("rollback-isolated reset output sample changed original custody")
				}
				if sample > 0 {
					t.Logf("warm_sample=%d changed=%d server_ms=%g client_explain=%s actual_guarded_update_client=%s root_shared_hit=%g root_shared_read=%g", sample, variant.changed, plan.ExecutionTime, explainElapsed, queryElapsed, plan.Plan.SharedHits, plan.Plan.SharedReads)
				}
			}
		})
	}
}

func assertPasswordResetCompletionOutputPointPlan(t *testing.T, root scimStandaloneMappingPlanNode, read bool) {
	t.Helper()
	seen := make(map[string]bool)
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			seen[node.Relation] = true
			keyed := strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "command_id")
			switch node.Relation {
			case "replacements":
				keyed = keyed && node.IndexName == "replacements_pkey"
			case "commands":
				keyed = keyed && node.IndexName == "commands_pkey" && strings.Contains(node.IndexCond, "purpose")
			default:
				t.Errorf("unexpected visible reset output point-query relation %s", node.Relation)
			}
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			if !indexed || !keyed || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("reset output query escaped exact keys: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !seen["commands"] || read && !seen["replacements"] {
		t.Error("reset output point query lost its journal or native replacement probe")
	}
	if root.SharedHits+root.SharedReads > 128 {
		t.Error("reset output point query exceeded 128 root shared-buffer accesses")
	}
}
