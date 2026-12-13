//go:build integration

package postgres

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizeMFAOTPInputQueriesAtScale(t *testing.T) {
	ctx, pool, scope, original, key, plan := mfaOTPInputDatabase(t)
	installMFAOTPInputMigration(t, ctx, pool)
	corpus, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(corpus) }()
	// Copy only noncredential synthetic rows. All native continuation primary
	// keys and subject FKs remain valid; copied plan bytes grant no new authority.
	if _, err := corpus.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version)
 VALUES('otp-input-sparse',$3,'suspended',1,1);
WITH n AS(SELECT decode('f7'||lpad(to_hex(g),30,'0'),'hex') id,
 CASE WHEN g<=5940 THEN $1 ELSE 'otp-input-sparse' END tenant FROM generate_series(1,6000) g)
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT n.id,n.tenant,k.purpose,k.fingerprint,k.fingerprint_key_version,k.safe_fields
 FROM n CROSS JOIN identity.identity_command_id_claims k WHERE k.command_id=$2;
WITH n AS(SELECT decode('f7'||lpad(to_hex(g),30,'0'),'hex') id,
 CASE WHEN g<=5940 THEN $1 ELSE 'otp-input-sparse' END tenant FROM generate_series(1,6000) g)
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,
 preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 SELECT n.id,n.tenant,c.purpose,c.state,c.generation,c.attempt,n.id,c.lease_until,
 c.heartbeat_at,c.created_at,c.updated_at,c.result_version,c.terminal_class,c.result,c.terminal_at,c.command_plan,c.preparation_profile,
 c.preparation_started_generation,c.preparation_ciphertext_generation,c.preparation_ciphertext,c.preparation_declaration
 FROM n CROSS JOIN identity.commands c WHERE c.command_id=$2;
INSERT INTO identity_mfa.continuations(tenant_id,continuation_id,user_id,state,version,scope_digest,otp_send_command_id,otp_send_factor_id)
 SELECT CASE WHEN g<=5940 THEN $1 ELSE 'otp-input-sparse' END,
 translate(rtrim(encode(decode('f7'||lpad(to_hex(g),30,'0'),'hex'),'base64'),'='),'+/','-_'),
 c.user_id,c.state,c.version,c.scope_digest,decode('f8'||lpad(to_hex(g),30,'0'),'hex'),c.otp_send_factor_id
 FROM generate_series(1,6000) g CROSS JOIN identity_mfa.continuations c WHERE c.continuation_id=$4;
ANALYZE identity.commands;ANALYZE identity.identity_command_id_claims;ANALYZE identity_mfa.continuations;
ANALYZE identity.users;ANALYZE identity.user_anonymize_cascades;ANALYZE identity.user_anonymize_consumers;`, pgx.QueryExecModeSimpleProtocol,
		string(scope.TenantID), key, string(scope.UserID), string(plan.MFACompletion.ID)); err != nil {
		t.Fatal("populate skewed exact-original query corpus", err)
	}
	var engine, columns, indexes string
	var commands, claims, continuations int
	if err := corpus.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_schema,table_name,ordinal_position)
 FROM information_schema.columns WHERE (table_schema,table_name) IN(('identity','commands'),('identity','identity_command_id_claims'),('identity_mfa','continuations'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN(('identity','commands'),('identity','identity_command_id_claims'),('identity_mfa','continuations'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.identity_command_id_claims),(SELECT count(*) FROM identity_mfa.continuations)`).
		Scan(&engine, &columns, &indexes, &commands, &claims, &continuations); err != nil || commands != 6003 || claims != 6003 || continuations != 6001 {
		t.Fatal("unexpected exact-original corpus", commands, claims, continuations, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s commands=%d claims=%d continuations=%d dense_added=5940 sparse_added=60", engine, columns, indexes, commands, claims, continuations)
	t.Log("New opt-in point queries, no predecessor. Native binary driver bindings, ordinary planner, one discarded warmup and three warm samples. Synthetic key/row-width corpus; small pending-admission tables. Setup and pool acquisition excluded. No production-scale, cold-cache, contention, durable-commit or whole-worker-throughput claim.")
	codecs := pgtype.NewMap()
	probe := func(t *testing.T, sql string, args []any, oidsWant []uint32, want int) {
		t.Helper()
		values, oids, formats, err := encodeWorkParameters(codecs, args)
		if err != nil || !slices.Equal(oids, oidsWant) || slices.Contains(formats, int16(0)) {
			t.Fatal("lost exact native binary binding types", oids, err)
		}
		for sample := range 4 {
			tx, err := corpus.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s';SET LOCAL lock_timeout='1s'`); err != nil {
				t.Fatal(err)
			}
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+sql, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode native point-query plan", err)
			}
			assertMFAOTPInputPointPlan(t, plans[0].Plan)
			if plans[0].Plan.ActualRows*plans[0].Plan.ActualLoops != float64(want) {
				t.Fatal("point query selected unexpected original")
			}
			start := time.Now()
			normal, err := tx.Query(ctx, sql, args...)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for normal.Next() {
				count++
			}
			err = normal.Err()
			normal.Close()
			elapsed := time.Since(start)
			if err != nil || count != want {
				t.Fatal("normal point query disagreed with instrumented result", count, err)
			}
			if sample > 0 {
				t.Logf("sample=%d SQL=%s OIDs=%v binary_format=1 actual_rows=%d normal_client=%s plan=%s", sample, sql, oids, count, elapsed, wire)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	textBytea := []uint32{pgtype.TextOID, pgtype.ByteaOID}
	sparseKey, err := hex.DecodeString("f7000000000000000000000000001770")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, tenant string
		key          []byte
		want         int
	}{
		{"dense", string(scope.TenantID), key, 1},
		{"sparse", "otp-input-sparse", sparseKey, 1},
		{"foreign tenant", "otp-input-sparse", key, 0},
		{"missing", string(scope.TenantID), make([]byte, 16), 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			probe(t, lockUserAnonymizeMFAOTPInputSQL, []any{test.tenant, test.key}, textBytea, test.want)
		})
	}
	challenge := make([]byte, 16)
	if err := corpus.QueryRow(ctx, `SELECT otp_send_command_id FROM identity_mfa.continuations WHERE tenant_id=$1 AND continuation_id=$2`, string(scope.TenantID), string(plan.MFACompletion.ID)).Scan(&challenge); err != nil {
		t.Fatal(err)
	}
	lineageArgs := []any{string(scope.TenantID), string(plan.MFACompletion.ID), string(scope.UserID), plan.MFACompletion.ScopeDigest[:], "2", challenge}
	lineageOIDs := []uint32{pgtype.TextOID, pgtype.TextOID, pgtype.TextOID, pgtype.ByteaOID, pgtype.TextOID, pgtype.ByteaOID}
	t.Run("exact continuation", func(t *testing.T) { probe(t, lockUserAnonymizeMFAOTPInputLineageSQL, lineageArgs, lineageOIDs, 1) })
	t.Run("foreign continuation subject", func(t *testing.T) {
		args := slices.Clone(lineageArgs)
		args[2] = "other-user"
		probe(t, lockUserAnonymizeMFAOTPInputLineageSQL, args, lineageOIDs, 0)
	})
	// EXPLAIN of an UPDATE omits nested trigger plans. Probe its exact native
	// admission statement as well as measuring the actual installed guard below.
	at := strings.Index(mfaOTPInputDispositionSQL, "PERFORM 1 FROM identity_mfa.continuations c")
	if at < 0 {
		t.Fatal("missing native input disposition admission")
	}
	admission, _, ok := strings.Cut(mfaOTPInputDispositionSQL[at:], "\n IF NOT FOUND THEN")
	if !ok {
		t.Fatal("missing native input disposition admission")
	}
	admission = strings.TrimSuffix(strings.TrimSpace(admission), ";")
	prefix := "decode('" + mfaOTPInputCompletionPrefix + "','hex')"
	admission = strings.NewReplacer("PERFORM 1", "SELECT 1", "OLD.tenant_id", "$1::text", "OLD.purpose", "$5::text", "OLD.command_id", "$2::bytea",
		"NEW.mfa_otp_input_erased_cascade_id", "$3::text", "NEW.mfa_otp_input_erased_generation", "$4::text::numeric",
		"OLD.command_plan", "$7::bytea", "=continuation ", "=$6::text ", "completion_at", "position("+prefix+" IN $7::bytea)", "completion_prefix", prefix).Replace(admission)
	var final []byte
	if err := corpus.QueryRow(ctx, `SELECT command_plan FROM identity.commands WHERE command_id=$1`, key).Scan(&final); err != nil {
		t.Fatal(err)
	}
	t.Run("trigger native admission", func(t *testing.T) {
		probe(t, admission, []any{string(scope.TenantID), key, string(scope.CascadeID), "1", mfaOTPInputPurpose, string(plan.MFACompletion.ID), final},
			[]uint32{pgtype.TextOID, pgtype.ByteaOID, pgtype.TextOID, pgtype.TextOID, pgtype.TextOID, pgtype.TextOID, pgtype.ByteaOID}, 1)
	})
	t.Run("guarded update and full stage", func(t *testing.T) {
		for sample := range 4 {
			tx, err := corpus.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `SAVEPOINT native_stage`); err != nil {
				t.Fatal(err)
			}
			args := []any{string(scope.TenantID), key, string(scope.CascadeID), "1"}
			values, oids, formats, err := encodeWorkParameters(codecs, args)
			if err != nil {
				t.Fatal(err)
			}
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+eraseUserAnonymizeMFAOTPInputSQL, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode guarded input update", err)
			}
			assertMFAOTPInputPointPlan(t, plans[0].Plan)
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT native_stage`); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			tag, err := tx.Exec(ctx, eraseUserAnonymizeMFAOTPInputSQL, args...)
			elapsed := time.Since(start)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("guarded original update failed", err)
			}
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT native_stage`); err != nil {
				t.Fatal(err)
			}
			start = time.Now()
			got, err := StageUserAnonymizeMFAOTPInputErasure(ctx, tx, scope, original, UserAnonymizeMFAOTPInputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7})
			if err != nil || got.Status != UserAnonymizeMFAOTPInputStaged {
				t.Fatal("normal full original stage failed", err)
			}
			if sample > 0 {
				t.Logf("sample=%d SQL=%s OIDs=%v binary_format=1 guarded_update_client=%s full_stage_client=%s plan=%s", sample, eraseUserAnonymizeMFAOTPInputSQL, oids, elapsed, time.Since(start), wire)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func assertMFAOTPInputPointPlan(t *testing.T, node scimStandaloneMappingPlanNode) {
	t.Helper()
	if slices.Contains([]string{"commands", "identity_command_id_claims", "continuations"}, node.Relation) && node.NodeType != "ModifyTable" {
		if node.IndexName == "" || !strings.Contains(node.IndexCond, "command_id") && !strings.Contains(node.IndexCond, "continuation_id") ||
			node.ActualLoops > 1 || node.ActualRows+node.Removed > 1 {
			t.Errorf("native input lookup lost point bound: relation=%s node=%s index=%s examined=%g", node.Relation, node.NodeType, node.IndexCond, node.ActualRows+node.Removed)
		}
	}
	for _, child := range node.Plans {
		assertMFAOTPInputPointPlan(t, child)
	}
}
