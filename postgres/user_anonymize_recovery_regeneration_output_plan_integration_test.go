//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizeRecoveryRegenerationOutputQueriesAtScale(t *testing.T) {
	ctx, pool, scope, command := recoveryRegenerationOutputDatabase(t)
	spec, _ := command.Feature()
	key, err := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	if err != nil {
		t.Fatal("decode native original command", err)
	}
	// Copy the existing checked row widths, but not genuine cryptographic
	// output or valid per-subject declarations. Only the original fixture is
	// used for authorized disposal; the extra rows establish point-access cost.
	if _, err := pool.Raw().Exec(ctx, `WITH corpus AS (
 SELECT decode('e7'||lpad(to_hex(g),30,'0'),'hex') command_id,
 CASE WHEN g<=5940 THEN $1 ELSE 'regeneration-plan-sparse' END tenant_id,g
 FROM generate_series(1,6000) g)
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT n.command_id,n.tenant_id,k.purpose,k.fingerprint,k.fingerprint_key_version,k.safe_fields
 FROM corpus n CROSS JOIN identity.identity_command_id_claims k WHERE k.command_id=$2;
WITH corpus AS (
 SELECT decode('e7'||lpad(to_hex(g),30,'0'),'hex') command_id,
 CASE WHEN g<=5940 THEN $1 ELSE 'regeneration-plan-sparse' END tenant_id
 FROM generate_series(1,6000) g)
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,
 preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 SELECT n.command_id,n.tenant_id,c.purpose,c.state,c.generation,c.attempt,n.command_id,c.lease_until,
 c.heartbeat_at,c.created_at,c.updated_at,c.result_version,c.terminal_class,c.result,c.terminal_at,c.command_plan,c.preparation_profile,
 c.preparation_started_generation,c.preparation_ciphertext_generation,c.preparation_ciphertext,c.preparation_declaration
 FROM corpus n CROSS JOIN identity.commands c WHERE c.command_id=$2;
INSERT INTO identity_mfa.recovery_sets(tenant_id,user_id,set_id,factor_id,set_version,row_version,state,code_count,
 key_version,created_command_id,created_purpose,created_at)
 SELECT CASE WHEN g<=5940 THEN $1 ELSE 'regeneration-plan-sparse' END,'plan-user-'||g::text,
 rtrim(translate(encode(decode('e7'||lpad(to_hex(g),30,'0'),'hex'),'base64'),'+/','-_'),'='),
 'plan-factor-'||g::text,3,1,2,2,1,decode('e7'||lpad(to_hex(g),30,'0'),'hex'),
 'identity.mfa.recovery-regenerate',now() FROM generate_series(1,6000) g`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), key); err != nil {
		t.Fatal("populate skewed native regeneration origin corpus", err)
	}
	history, err := (UserAnonymizeRecoveryRegenerationOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install populated native regeneration disposition history", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims;
 ANALYZE identity_mfa.recovery_sets`); err != nil {
		t.Fatal("analyze populated exact-origin corpus", err)
	}
	var engine, columns, indexes string
	var commands, claims, sets int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE (table_schema,table_name) IN (('identity','commands'),('identity','identity_command_id_claims'),('identity_mfa','recovery_sets'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','commands'),('identity','identity_command_id_claims'),('identity_mfa','recovery_sets'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM identity_mfa.recovery_sets)`).Scan(&engine, &columns, &indexes, &commands, &claims, &sets); err != nil || commands != 6003 || claims != 6003 || sets != 6001 {
		t.Fatal("unexpected regeneration point-query corpus cardinality", commands, claims, sets, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; commands=%d claims=%d native_sets=%d additional_dense_origins=5940 additional_sparse_origins=60", engine, columns, indexes, commands, claims, sets)
	t.Log("New statements, no predecessor. Native Go string/bytea bindings and unforced planner. One discarded warmup and three warm samples; reads execute original SQL separately from EXPLAIN. Authorized UPDATE uses the original encoded fixture, real frozen admission, savepoint rollback and outer rollback. Trigger-internal plans are not expanded. Setup/pool acquisition excluded; no genuine cryptographic generation, full owner-operation latency, cold-cache, concurrency, commit/durability or production-throughput claim.")
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			if err := tx.Rollback(cleanup); err != nil {
				t.Error("rollback isolated regeneration plan sample", err)
			}
		})
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	for _, test := range []struct {
		name, tenant, user, set string
		key                     []byte
		command                 bool
	}{
		{"dense-native-hit", string(scope.TenantID), string(scope.UserID), string(spec.Binding.CommandID), key, true},
		{"sparse-native-hit", "regeneration-plan-sparse", "plan-user-5999", recoveryRegenerationPlanCommandID(5999), recoveryRegenerationPlanKey(5999), true},
		{"missing-command", string(scope.TenantID), string(scope.UserID), "", recoveryRegenerationPlanKey(6001), false},
		{"wrong-user", string(scope.TenantID), "another-user", "", key, true},
		{"foreign-tenant", "regeneration-plan-sparse", string(scope.UserID), "", key, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			for sample := range 4 {
				t.Run(fmt.Sprintf("sample-%d", sample), func(t *testing.T) {
					tx := begin(t)
					args := []any{test.tenant, test.key, test.user}
					plan := explainRecoveryRegenerationOutput(t, ctx, tx, lockUserAnonymizeRecoveryRegenerationOutputSQL, args, sample)
					assertRecoveryRegenerationOutputPointPlan(t, plan.Plan, true)
					want := 0
					if test.command {
						want = 1
					}
					if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(want) {
						t.Fatal("locked read returned another command or tenant")
					}
					started := time.Now()
					rows, err := tx.Query(ctx, lockUserAnonymizeRecoveryRegenerationOutputSQL, args...)
					if err != nil {
						t.Fatal("execute native locked read", err)
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
						values, err := row.Values()
						if err != nil {
							return "", err
						}
						if len(values) != 21 || values[2] != "3" || values[3] != true || values[4] != "2" || values[5] != "2" || values[6] != nil || values[7] != nil {
							return "", fmt.Errorf("locked read changed native output custody")
						}
						setID, ok := values[0].(string)
						if !ok || (setID != "" && values[1] != "3") {
							return "", fmt.Errorf("locked read changed native origin attribution")
						}
						return setID, nil
					})
					elapsed := time.Since(started)
					if err != nil || len(selected) != want || (want == 1 && selected[0] != test.set) {
						t.Fatal("locked read did not preserve exact native origin hit/miss", err)
					}
					if sample > 0 {
						t.Logf("warm_sample=%d command_rows=%d native_origin=%t client_query=%s", sample, want, test.set != "", elapsed)
					}
				})
			}
		})
	}
	t.Run("authorized-update-and-retained-marker", func(t *testing.T) {
		for sample := range 4 {
			t.Run(fmt.Sprintf("sample-%d", sample), func(t *testing.T) {
				tx := begin(t)
				admission, err := LockUserAnonymizeConsumerAdmission(ctx, tx, scope, UserAnonymizeConsumerSelection{
					ID: anonymizeFactorOwner, Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7,
				})
				if err != nil || admission.Held {
					t.Fatal("lock original frozen MFA admission", err)
				}
				const preservedSQL = `SELECT
 (to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','recovery_regeneration_output_erased_cascade_id','recovery_regeneration_output_erased_generation'])::text,
 to_jsonb(s)::text,c.preparation_ciphertext IS NULL AND c.preparation_ciphertext_generation IS NULL
 AND c.recovery_regeneration_output_erased_cascade_id=$3 AND c.recovery_regeneration_output_erased_generation=1
 FROM identity.commands c JOIN identity_mfa.recovery_sets s
 ON (s.tenant_id,s.created_purpose,s.created_command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE c.tenant_id=$1 AND c.purpose='identity.mfa.recovery-regenerate' AND c.command_id=$2`
				var before, nativeBefore string
				var erased *bool
				if err := tx.QueryRow(ctx, preservedSQL, string(scope.TenantID), key, string(scope.CascadeID)).Scan(&before, &nativeBefore, &erased); err != nil {
					t.Fatal("read original retained custody", err)
				}
				if _, err := tx.Exec(ctx, `SAVEPOINT regeneration_output_plan`); err != nil {
					t.Fatal(err)
				}
				args := []any{string(scope.TenantID), key, string(scope.CascadeID), "1"}
				plan := explainRecoveryRegenerationOutput(t, ctx, tx, eraseUserAnonymizeRecoveryRegenerationOutputSQL, args, sample)
				assertRecoveryRegenerationOutputPointPlan(t, plan.Plan, false)
				if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT regeneration_output_plan`); err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				tag, err := tx.Exec(ctx, eraseUserAnonymizeRecoveryRegenerationOutputSQL, args...)
				elapsed := time.Since(started)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatal("original authorized output was not erased once", err)
				}
				var after, nativeAfter string
				if err := tx.QueryRow(ctx, preservedSQL, string(scope.TenantID), key, string(scope.CascadeID)).Scan(&after, &nativeAfter, &erased); err != nil || before != after || nativeBefore != nativeAfter || erased == nil || !*erased {
					t.Fatal("output disposal changed retained command or native custody", err)
				}
				markerArgs := []any{string(scope.TenantID), key}
				markerPlan := explainRecoveryRegenerationOutput(t, ctx, tx, readErasedRecoveryRegenerationOutputSQL, markerArgs, sample)
				assertRecoveryRegenerationOutputPointPlan(t, markerPlan.Plan, false)
				var cascade, generation string
				if err := tx.QueryRow(ctx, readErasedRecoveryRegenerationOutputSQL, markerArgs...).Scan(&cascade, &generation); err != nil || cascade != string(scope.CascadeID) || generation != "1" || markerPlan.Plan.ActualRows != 1 {
					t.Fatal("retained marker lost exact original disposition", err)
				}
				for _, miss := range []struct {
					name, tenant string
					key          []byte
				}{
					{"already-erased", string(scope.TenantID), key},
					{"missing-command", string(scope.TenantID), recoveryRegenerationPlanKey(6001)},
					{"foreign-tenant", "regeneration-plan-sparse", key},
				} {
					t.Run(miss.name, func(t *testing.T) {
						missArgs := []any{miss.tenant, miss.key, string(scope.CascadeID), "1"}
						missPlan := explainRecoveryRegenerationOutput(t, ctx, tx, eraseUserAnonymizeRecoveryRegenerationOutputSQL, missArgs, sample)
						assertRecoveryRegenerationOutputPointPlan(t, missPlan.Plan, false)
						if tag, err := tx.Exec(ctx, eraseUserAnonymizeRecoveryRegenerationOutputSQL, missArgs...); err != nil || tag.RowsAffected() != 0 {
							t.Fatal("exact UPDATE retry or miss changed another output", err)
						}
						if miss.name == "already-erased" {
							return
						}
						missMarkerArgs := []any{miss.tenant, miss.key}
						missMarkerPlan := explainRecoveryRegenerationOutput(t, ctx, tx, readErasedRecoveryRegenerationOutputSQL, missMarkerArgs, sample)
						assertRecoveryRegenerationOutputPointPlan(t, missMarkerPlan.Plan, false)
						if err := tx.QueryRow(ctx, readErasedRecoveryRegenerationOutputSQL, missMarkerArgs...).Scan(&cascade, &generation); !errors.Is(err, pgx.ErrNoRows) || missMarkerPlan.Plan.ActualRows != 0 {
							t.Fatal("marker miss returned another original disposition", err)
						}
					})
				}
				if sample > 0 {
					t.Logf("warm_sample=%d changed=1 client_update=%s", sample, elapsed)
				}
			})
		}
	})
}

func recoveryRegenerationPlanKey(ordinal uint64) []byte {
	key := make([]byte, 16)
	key[0] = 0xe7
	binary.BigEndian.PutUint64(key[8:], ordinal)
	return key
}

func recoveryRegenerationPlanCommandID(ordinal uint64) string {
	return base64.RawURLEncoding.EncodeToString(recoveryRegenerationPlanKey(ordinal))
}

func explainRecoveryRegenerationOutput(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, args []any, sample int) scimStandaloneMappingPlan {
	t.Helper()
	codecs := pgtype.NewMap()
	values, oids, formats, err := encodeWorkParameters(codecs, args)
	if err != nil {
		t.Fatal("encode original native query binding types", err)
	}
	wantOIDs := []uint32{pgtype.TextOID, pgtype.ByteaOID}
	for range len(args) - 2 {
		wantOIDs = append(wantOIDs, pgtype.TextOID)
	}
	if !slices.Equal(oids, wantOIDs) || slices.Contains(formats, int16(0)) {
		t.Fatal("point-query bindings lost native text/bytea binary types")
	}
	started := time.Now()
	rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
		"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil))
	encoded, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
	elapsed := time.Since(started)
	var plans []scimStandaloneMappingPlan
	if err != nil || json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 {
		t.Fatal("decode original regeneration point-query plan", err)
	}
	if plans[0].ExecutionTime > 1000 {
		t.Fatal("point-query server execution exceeded one-second local budget")
	}
	if sample > 0 {
		t.Logf("warm_sample=%d SQL=%s Go_bindings=string,[]byte[,string...] OIDs=%v binary_format=1 server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g", sample, sql, oids, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
	}
	return plans[0]
}

func assertRecoveryRegenerationOutputPointPlan(t *testing.T, root scimStandaloneMappingPlanNode, joined bool) {
	t.Helper()
	seen := make(map[string]bool)
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			seen[node.Relation] = true
			keyed := node.IndexName != "" && strings.Contains(node.IndexCond, "command_id")
			switch node.Relation {
			case "commands":
				keyed = keyed && strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "purpose")
			case "identity_command_id_claims":
				// Its global command primary key can reject tenant/purpose as
				// filters; that is still at most one examined claim.
			case "recovery_sets":
				keyed = keyed && strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "created_purpose") && strings.Contains(node.IndexCond, "created_command_id")
			default:
				t.Errorf("unexpected visible regeneration point-query relation %s", node.Relation)
			}
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			if !indexed || !keyed || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("regeneration point-query work escaped exact keys: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !seen["commands"] || (joined && (!seen["identity_command_id_claims"] || !seen["recovery_sets"])) || root.SharedHits+root.SharedReads > 256 {
		t.Error("regeneration query lost a required point probe or exceeded 256 root shared-buffer accesses")
	}
}
