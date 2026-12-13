//go:build integration

package postgres

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizeTOTPStepUpOutputQueriesAtScale(t *testing.T) {
	ctx, pool, scope, key := totpStepUpOutputMigrationDatabase(t)
	history, err := (UserAnonymizeTOTPStepUpOutputMigrationSource{Version: 24, ValidationVersion: 25}).Load(ctx)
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
			t.Fatal("install step-up output migration", step.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	corpus, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(corpus) }()
	var enrollmentKey, revealKey []byte
	if err := corpus.QueryRow(ctx, `SELECT created_command_id,reveal_command_id FROM identity_mfa.totp_factors
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&enrollmentKey, &revealKey); err != nil {
		t.Fatal("load separate native enrollment and reveal origins", err)
	}
	// Each synthetic verification keeps its own enrollment, reveal and step-up
	// command lineage. Copied opaque bytes are not additional authenticated
	// authority; only the original has matching encoded custody and admission.
	if _, err := corpus.Exec(ctx, `WITH corpus AS (
 SELECT decode(p.prefix||lpad(to_hex(g),30,'0'),'hex') command_id,
 CASE WHEN g<=5940 THEN $1 ELSE 'stepup-plan-sparse' END tenant_id,p.original
 FROM generate_series(1,6000) g
 CROSS JOIN (VALUES('f8',$2::bytea),('f9',$3::bytea),('fa',$4::bytea)) p(prefix,original))
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT n.command_id,n.tenant_id,k.purpose,k.fingerprint,k.fingerprint_key_version,k.safe_fields
 FROM corpus n JOIN identity.identity_command_id_claims k ON k.command_id=n.original;
WITH corpus AS (
 SELECT decode(p.prefix||lpad(to_hex(g),30,'0'),'hex') command_id,
 CASE WHEN g<=5940 THEN $1 ELSE 'stepup-plan-sparse' END tenant_id,p.original
 FROM generate_series(1,6000) g
 CROSS JOIN (VALUES('f8',$2::bytea),('f9',$3::bytea),('fa',$4::bytea)) p(prefix,original))
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,
 preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 SELECT n.command_id,n.tenant_id,c.purpose,c.state,c.generation,c.attempt,n.command_id,c.lease_until,
 c.heartbeat_at,c.created_at,c.updated_at,c.result_version,c.terminal_class,c.result,c.terminal_at,c.command_plan,c.preparation_profile,
 c.preparation_started_generation,c.preparation_ciphertext_generation,c.preparation_ciphertext,c.preparation_declaration
 FROM corpus n JOIN identity.commands c ON c.command_id=n.original;
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,encrypted_secret,created_purpose,created_command_id,
 row_version,reveal_consumed,reveal_command_id,reveal_before_version)
 SELECT CASE WHEN g<=5940 THEN $1 ELSE 'stepup-plan-sparse' END,'stepup-plan-user-'||g::text,'stepup-plan-factor-'||g::text,
 1,decode(repeat('19',64),'hex'),'identity.mfa.enable',decode('f8'||lpad(to_hex(g),30,'0'),'hex'),
 2,true,decode('f9'||lpad(to_hex(g),30,'0'),'hex'),1 FROM generate_series(1,6000) g;
INSERT INTO identity_mfa.factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,
 command_id,purpose,record)
 SELECT translate(rtrim(encode(decode('fa'||lpad(to_hex(g),30,'0'),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN g<=5940 THEN $1 ELSE 'stepup-plan-sparse' END,'stepup-plan-user-'||g::text,'stepup-plan-factor-'||g::text,
 1,1,decode('fa'||lpad(to_hex(g),30,'0'),'hex'),'identity.mfa.totp-verify',decode(repeat('1a',64),'hex')
 FROM generate_series(1,6000) g;
ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims;
ANALYZE identity_mfa.totp_factors; ANALYZE identity_mfa.factor_verifications;
ANALYZE identity.users; ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers;`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), enrollmentKey, revealKey, key); err != nil {
		t.Fatal("populate skewed native verification-origin corpus without weakening foreign keys", err)
	}
	var engine, columns, indexes string
	var commands, claims, factors, proofs int
	if err := corpus.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE (table_schema,table_name) IN (('identity','commands'),('identity','identity_command_id_claims'),
 ('identity_mfa','totp_factors'),('identity_mfa','factor_verifications'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','commands'),('identity','identity_command_id_claims'),
 ('identity_mfa','totp_factors'),('identity_mfa','factor_verifications'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM identity_mfa.totp_factors),(SELECT count(*) FROM identity_mfa.factor_verifications)`).Scan(
		&engine, &columns, &indexes, &commands, &claims, &factors, &proofs); err != nil || commands != 18004 || claims != 18004 || factors != 6001 || proofs != 6001 {
		t.Fatal("unexpected step-up query corpus", commands, claims, factors, proofs, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s commands=%d claims=%d factors=%d proofs=%d added_dense_lineages=5940 added_sparse_lineages=60", engine, columns, indexes, commands, claims, factors, proofs)
	t.Log("New exact-verification statements, no predecessor. Native text/bytea binary bindings and ordinary planner; one discarded warmup and three warm samples, normal execution separate from EXPLAIN. Synthetic native key shapes and copied row widths, opaque noncredential bytes, small admission tables. No genuine authentication, proof signing, encryption, cold-cache, contention, commit/durability, production-scale or full-worker throughput claim. Corpus is uncommitted; every timing sample rolls back a borrowed savepoint.")
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := corpus.Begin(ctx)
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
			assertTOTPStepUpOutputPointPlan(t, plan.Plan)
			if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(want) {
				t.Fatal("exact step-up read selected foreign or absent custody")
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
				t.Fatal("normal step-up read changed cardinality", count, err)
			}
			if sample > 0 {
				t.Logf("warm_sample=%d client_normal_query=%s rows=%d plan=%+v", sample, time.Since(started), count, plan.Plan)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	sparse := make([]byte, 16)
	sparse[0], sparse[14], sparse[15] = 0xfa, 0x17, 0x70 // ordinal 6000
	missing := make([]byte, 16)
	missing[0] = 0xfb
	for _, test := range []struct {
		name, tenant, user string
		key                []byte
		want, wantMarker   int
	}{
		{"dense", string(scope.TenantID), string(scope.UserID), key, 1, 1},
		{"sparse", "stepup-plan-sparse", "stepup-plan-user-6000", sparse, 1, 1},
		{"missing", string(scope.TenantID), string(scope.UserID), missing, 0, 0},
		{"wrong-subject", string(scope.TenantID), "other-user", key, 0, 1},
		{"foreign-tenant", "stepup-plan-sparse", string(scope.UserID), key, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			proof := base64.RawURLEncoding.EncodeToString(test.key)
			probe(t, lockUserAnonymizeTOTPStepUpOutputSQL, []any{test.tenant, test.key, test.user, proof}, test.want)
			probe(t, readErasedTOTPStepUpOutputSQL, []any{test.tenant, test.key}, test.wantMarker)
		})
	}
	admissionAt := strings.Index(totpStepUpOutputDispositionSQL, "PERFORM 1 FROM identity_mfa.factor_verifications v")
	if admissionAt < 0 {
		t.Fatal("native step-up guard admission is absent")
	}
	admissionSQL, _, found := strings.Cut(totpStepUpOutputDispositionSQL[admissionAt:], "\n IF NOT FOUND THEN")
	if !found {
		t.Fatal("native step-up guard admission is unterminated")
	}
	admissionSQL = strings.TrimSuffix(strings.TrimSpace(admissionSQL), ";")
	admissionSQL = strings.NewReplacer("PERFORM 1", "SELECT 1", "OLD.tenant_id", "$1::text", "OLD.purpose", "$5::text", "OLD.command_id", "$2::bytea",
		"NEW.totp_stepup_output_erased_cascade_id", "$3::text", "NEW.totp_stepup_output_erased_generation", "$4::text::numeric").Replace(admissionSQL)
	t.Run("trigger-native-admission", func(t *testing.T) {
		probe(t, admissionSQL, []any{string(scope.TenantID), key, string(scope.CascadeID), "1", totpStepUpOutputPurpose}, 1)
	})
	original := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
	selection := UserAnonymizeTOTPStepUpOutputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7}
	t.Run("guarded-update-marker-and-owning-operation", func(t *testing.T) {
		for sample := range 4 {
			tx := begin(t)
			args := []any{string(scope.TenantID), key, string(scope.CascadeID), "1"}
			if _, err := tx.Exec(ctx, `SAVEPOINT stepup_explain`); err != nil {
				t.Fatal(err)
			}
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, args)
			if err != nil || !slices.Equal(oids, []uint32{pgtype.TextOID, pgtype.ByteaOID, pgtype.TextOID, pgtype.TextOID}) || slices.Contains(formats, int16(0)) {
				t.Fatal("step-up update lost native text/bytea binary bindings", err)
			}
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
				"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+eraseUserAnonymizeTOTPStepUpOutputSQL, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			var plans []struct {
				scimStandaloneMappingPlan
				Triggers []struct {
					Name  string  `json:"Trigger Name"`
					Time  float64 `json:"Time"`
					Calls float64 `json:"Calls"`
				} `json:"Triggers"`
			}
			if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode native step-up update and guard timing", err)
			}
			assertTOTPStepUpOutputPointPlan(t, plans[0].Plan)
			guardCalls := float64(0)
			for _, trigger := range plans[0].Triggers {
				if trigger.Name == "identity_totp_stepup_output_disposition_update" {
					guardCalls += trigger.Calls
				}
			}
			if guardCalls != 1 || plans[0].ExecutionTime > 1000 {
				t.Fatal("step-up update did not execute exactly one bounded native guard", guardCalls, plans[0].ExecutionTime)
			}
			if sample > 0 {
				t.Logf("warm_sample=%d SQL=%s Go_bindings=string,[]byte,string,string OIDs=%v binary_format=1 guarded_plan=%s", sample, eraseUserAnonymizeTOTPStepUpOutputSQL, oids, wire)
			}
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT stepup_explain`); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			tag, err := tx.Exec(ctx, eraseUserAnonymizeTOTPStepUpOutputSQL, args...)
			elapsed := time.Since(started)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("normal step-up guarded update did not affect exactly the original", tag.RowsAffected(), err)
			}
			var cascade, generation string
			if err := tx.QueryRow(ctx, readErasedTOTPStepUpOutputSQL, string(scope.TenantID), key).Scan(&cascade, &generation); err != nil || cascade != string(scope.CascadeID) || generation != "1" {
				t.Fatal("step-up update did not retain the exact marker", err)
			}
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT stepup_explain`); err != nil {
				t.Fatal(err)
			}
			started = time.Now()
			result, err := StageUserAnonymizeTOTPStepUpOutputErasure(ctx, tx, scope, original, selection)
			if err != nil || result.Status != UserAnonymizeTOTPStepUpOutputStaged {
				t.Fatal("normal owning step-up operation failed on populated lawful scope", result, err)
			}
			if sample > 0 {
				t.Logf("warm_sample=%d client_normal_guarded_update=%s affected_rows=1 client_full_stage=%s; one admission, one locked verification-origin read and at most one update, no discovery", sample, elapsed, time.Since(started))
			}
			lockPlan := explainRecoveryRegenerationOutput(t, ctx, tx, lockUserAnonymizeTOTPStepUpOutputSQL,
				[]any{string(scope.TenantID), key, string(scope.UserID), string(original)}, sample)
			markerPlan := explainRecoveryRegenerationOutput(t, ctx, tx, readErasedTOTPStepUpOutputSQL, []any{string(scope.TenantID), key}, sample)
			assertTOTPStepUpOutputPointPlan(t, lockPlan.Plan)
			assertTOTPStepUpOutputPointPlan(t, markerPlan.Plan)
			if lockPlan.Plan.ActualRows*lockPlan.Plan.ActualLoops != 1 || markerPlan.Plan.ActualRows*markerPlan.Plan.ActualLoops != 1 {
				t.Fatal("retained step-up marker replay lost original custody")
			}
			started = time.Now()
			replay, err := StageUserAnonymizeTOTPStepUpOutputErasure(ctx, tx, scope, original, selection)
			if err != nil || replay.Status != UserAnonymizeTOTPStepUpOutputStaged {
				t.Fatal("same-cascade retained-marker replay failed", replay, err)
			}
			if sample > 0 {
				t.Logf("warm_sample=%d client_retained_marker_replay=%s; one admission and one locked verification-origin read, no update", sample, time.Since(started))
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func assertTOTPStepUpOutputPointPlan(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	assertOTPReplacementOutputPointPlan(t, root)
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation == "factor_verifications" && !strings.Contains(node.IndexCond, "command_id") && !strings.Contains(node.IndexCond, "proof_id") {
			t.Errorf("step-up origin lookup lost its exact native command or proof index: %s", node.IndexCond)
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if root.SharedHits+root.SharedReads > 256 {
		t.Error("step-up point query exceeded the existing 256 root shared-buffer access budget")
	}
}
