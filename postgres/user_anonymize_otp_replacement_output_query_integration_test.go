//go:build integration

package postgres

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeOTPReplacementOutputQueriesAtScale(t *testing.T) {
	ctx, pool, scope, command := otpReplacementOutputDatabase(t)
	spec, _ := command.Feature()
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	history, err := (UserAnonymizeOTPReplacementOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	// Copy the actual command row widths, but no real generated secrets. The
	// additional rows exercise exact native indexes; only the original command
	// has a genuine encoded binding/receipt and pending cascade admission.
	if _, err := pool.Raw().Exec(ctx, `WITH corpus AS (
 SELECT decode('f3'||lpad(to_hex(g),30,'0'),'hex') command_id,
 CASE WHEN g<=5940 THEN $1 ELSE 'replacement-plan-sparse' END tenant_id,g FROM generate_series(1,6000) g)
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT n.command_id,n.tenant_id,k.purpose,k.fingerprint,k.fingerprint_key_version,k.safe_fields
 FROM corpus n CROSS JOIN identity.identity_command_id_claims k WHERE k.command_id=$2;
WITH corpus AS (
 SELECT decode('f3'||lpad(to_hex(g),30,'0'),'hex') command_id,
 CASE WHEN g<=5940 THEN $1 ELSE 'replacement-plan-sparse' END tenant_id FROM generate_series(1,6000) g)
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,
 preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 SELECT n.command_id,n.tenant_id,c.purpose,c.state,c.generation,c.attempt,n.command_id,c.lease_until,
 c.heartbeat_at,c.created_at,c.updated_at,c.result_version,c.terminal_class,c.result,c.terminal_at,c.command_plan,c.preparation_profile,
 c.preparation_started_generation,c.preparation_ciphertext_generation,c.preparation_ciphertext,c.preparation_declaration
 FROM corpus n CROSS JOIN identity.commands c WHERE c.command_id=$2;
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,identifier_id,created_purpose,created_command_id,replaces_factor_id,replaces_version)
 SELECT CASE WHEN g<=5940 THEN $1 ELSE 'replacement-plan-sparse' END,'plan-user-'||g::text,'plan-factor-'||g::text,
 1,'retained-recipient','identity.mfa.factor-update',decode('f3'||lpad(to_hex(g),30,'0'),'hex'),'plan-predecessor-'||g::text,3
 FROM generate_series(1,6000) g;
INSERT INTO identity_mfa.otp_factor_update_effects
 SELECT CASE WHEN g<=5940 THEN $1 ELSE 'replacement-plan-sparse' END,'plan-user-'||g::text,
 decode('f3'||lpad(to_hex(g),30,'0'),'hex'),'identity.mfa.factor-update','plan-predecessor-'||g::text,
 2,3,2,2,'plan-proof-'||g::text,3,'plan-factor-'||g::text FROM generate_series(1,6000) g;
INSERT INTO identity_mfa.otp_factor_verifications
 SELECT CASE WHEN g<=5940 THEN $1 ELSE 'replacement-plan-sparse' END,'plan-user-'||g::text,
 'plan-proof-'||g::text,decode('f3'||lpad(to_hex(g),30,'0'),'hex'),'identity.mfa.factor-update' FROM generate_series(1,6000) g;
INSERT INTO identity_mfa.recovery_sets
 SELECT CASE WHEN g<=5940 THEN $1 ELSE 'replacement-plan-sparse' END,'plan-user-'||g::text,
 'plan-factor-'||g::text,'plan-factor-'||g::text,2,1,'identity.mfa.factor-update',decode('f3'||lpad(to_hex(g),30,'0'),'hex'),'otp'
 FROM generate_series(1,6000) g;
INSERT INTO identity_mfa.recovery_codes
 SELECT CASE WHEN g<=5940 THEN $1 ELSE 'replacement-plan-sparse' END,'plan-factor-'||g::text,i,
 decode(repeat('31',32),'hex') FROM generate_series(1,6000) g CROSS JOIN generate_series(0,1) i;
ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims; ANALYZE identity_mfa.otp_factors;
ANALYZE identity_mfa.otp_factor_update_effects; ANALYZE identity_mfa.otp_factor_verifications;
ANALYZE identity_mfa.recovery_sets; ANALYZE identity_mfa.recovery_codes;`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), key); err != nil {
		t.Fatal("populate skewed native replacement point-access corpus", err)
	}
	var engine, columns, indexes string
	var commands, factors, effects, sets, codes int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE table_schema IN('identity','identity_mfa') AND table_name IN('commands','identity_command_id_claims','otp_factors',
 'otp_factor_update_effects','otp_factor_verifications','recovery_sets','recovery_codes')),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE schemaname IN('identity','identity_mfa') AND tablename IN('commands','identity_command_id_claims','otp_factors',
 'otp_factor_update_effects','otp_factor_verifications','recovery_sets','recovery_codes')),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity_mfa.otp_factors),
 (SELECT count(*) FROM identity_mfa.otp_factor_update_effects),(SELECT count(*) FROM identity_mfa.recovery_sets),
 (SELECT count(*) FROM identity_mfa.recovery_codes)`).Scan(&engine, &columns, &indexes, &commands, &factors, &effects, &sets, &codes); err != nil || commands != 6004 || factors != 6001 || effects != 6001 || sets != 6002 || codes != 12004 {
		t.Fatal("unexpected replacement corpus cardinality", commands, factors, effects, sets, codes, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s commands=%d factors=%d effects=%d sets=%d codes=%d added_dense=5940 added_sparse=60", engine, columns, indexes, commands, factors, effects, sets, codes)
	t.Log("New exact-origin statements, no predecessor. Native Go text/bytea binary bindings and ordinary planner; one discarded warmup and three warm samples, with normal execution separate from EXPLAIN. Synthetic native key shapes/row widths, small admission tables, no genuine encryption or production throughput claim. Guarded UPDATE includes actual trigger execution; trigger admission plan measured separately. No cold-cache, concurrency or commit/durability claim. Each sample rolls back.")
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
	probe := func(t *testing.T, sql string, args []any, want int) {
		t.Helper()
		for sample := range 4 {
			tx := begin(t)
			plan := explainRecoveryRegenerationOutput(t, ctx, tx, sql, args, sample)
			assertOTPReplacementOutputPointPlan(t, plan.Plan)
			if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(want) {
				t.Fatal("point read selected foreign or absent custody")
			}
			started := time.Now()
			rows, err := tx.Query(ctx, sql, args...)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for rows.Next() {
				count++
			}
			err = rows.Err()
			rows.Close()
			if err != nil || count != want {
				t.Fatal("normal point read changed returned cardinality", count, err)
			}
			if sample > 0 {
				t.Logf("warm_sample=%d client_normal_query=%s rows=%d", sample, time.Since(started), count)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	sparse := make([]byte, 16)
	sparse[0], sparse[14], sparse[15] = 0xf3, 0x17, 0x70 // ordinal 6000
	missing := make([]byte, 16)
	missing[0] = 0xf4
	for _, test := range []struct {
		name, tenant, user string
		key                []byte
		want               int
	}{
		{"dense", string(scope.TenantID), string(scope.UserID), key, 1},
		{"sparse", "replacement-plan-sparse", "plan-user-6000", sparse, 1},
		{"missing", string(scope.TenantID), string(scope.UserID), missing, 0},
		{"wrong subject", string(scope.TenantID), "other-user", key, 0},
		{"foreign tenant", "replacement-plan-sparse", string(scope.UserID), key, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			probe(t, lockUserAnonymizeOTPReplacementOutputSQL, []any{test.tenant, test.key, test.user}, test.want)
		})
	}
	admissionAt := strings.Index(otpReplacementOutputGuardSQL, "PERFORM 1 FROM identity_mfa.otp_factors n")
	if admissionAt < 0 {
		t.Fatal("native trigger admission is absent")
	}
	admissionSQL, _, found := strings.Cut(otpReplacementOutputGuardSQL[admissionAt:], ";")
	if !found {
		t.Fatal("native trigger admission is unterminated")
	}
	admissionSQL = strings.NewReplacer("PERFORM 1", "SELECT 1", "OLD.tenant_id", "$1::text", "OLD.purpose", "$5::text", "OLD.command_id", "$2::bytea",
		"NEW.otp_replacement_output_erased_cascade_id", "$3::text", "NEW.otp_replacement_output_erased_generation", "$4::text::numeric").Replace(admissionSQL)
	t.Run("trigger native admission", func(t *testing.T) {
		probe(t, admissionSQL, []any{string(scope.TenantID), key, string(scope.CascadeID), "1", otpReplacementOutputPurpose}, 1)
	})
	t.Run("guarded update marker and owning operation", func(t *testing.T) {
		for sample := range 4 {
			tx := begin(t)
			args := []any{string(scope.TenantID), key, string(scope.CascadeID), "1"}
			if _, err := tx.Exec(ctx, `SAVEPOINT replacement_plan`); err != nil {
				t.Fatal(err)
			}
			plan := explainRecoveryRegenerationOutput(t, ctx, tx, eraseUserAnonymizeOTPReplacementOutputSQL, args, sample)
			assertOTPReplacementOutputPointPlan(t, plan.Plan)
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT replacement_plan`); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			got, err := StageUserAnonymizeOTPReplacementOutputErasure(ctx, tx, scope, spec.Binding.CommandID,
				UserAnonymizeOTPReplacementOutputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7})
			elapsed := time.Since(started)
			if err != nil || got.Status != UserAnonymizeOTPReplacementOutputStaged {
				t.Fatal("normal admitted original disposal failed", err)
			}
			marker := explainRecoveryRegenerationOutput(t, ctx, tx, readErasedOTPReplacementOutputSQL, []any{string(scope.TenantID), key}, sample)
			assertOTPReplacementOutputPointPlan(t, marker.Plan)
			var cascade, generation string
			if err := tx.QueryRow(ctx, readErasedOTPReplacementOutputSQL, string(scope.TenantID), key).Scan(&cascade, &generation); err != nil || cascade != string(scope.CascadeID) || generation != "1" {
				t.Fatal("exact original marker was not retained", err)
			}
			if sample > 0 {
				t.Logf("warm_sample=%d normal_admission_origin_validation_update=%s; one admission, one locked origin read and at most one update, no discovery", sample, elapsed)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func assertOTPReplacementOutputPointPlan(t *testing.T, node scimStandaloneMappingPlanNode) {
	t.Helper()
	if node.Relation != "" && node.NodeType != "ModifyTable" {
		large := node.Relation != "users" && node.Relation != "user_anonymize_cascades" && node.Relation != "user_anonymize_consumers"
		if large {
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			if !indexed || node.IndexCond == "" || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 2 {
				t.Errorf("native replacement query escaped point indexes: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
	}
	for _, child := range node.Plans {
		assertOTPReplacementOutputPointPlan(t, child)
	}
}
