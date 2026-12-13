//go:build integration

package postgres

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizeTOTPEnrollmentOutputQueriesAtScale(t *testing.T) {
	ctx, pool, scope, command, _ := totpEnrollmentOutputDatabase(t)
	history, err := (UserAnonymizeTOTPEnrollmentOutputMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	spec, _ := command.Feature()
	key, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
	corpus, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(corpus) }()
	if _, err := corpus.Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('07'||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN n<=3960 THEN $1 ELSE 'totp-output-sparse' END,
 'identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,4000) n
 RETURNING command_id,tenant_id,purpose)
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 SELECT command_id,tenant_id,purpose,'committed',3,3,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),
 decode('a0','hex'),4,2,2,decode(repeat('5a',256),'hex'),decode('a0','hex') FROM claims;
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,encrypted_secret,created_purpose,created_command_id)
 SELECT CASE WHEN n<=3960 THEN $1 ELSE 'totp-output-sparse' END,$2,
 rtrim(translate(encode(decode('07'||lpad(to_hex(n),30,'0'),'hex'),'base64'),'+/','-_'),'='),
 1,decode(repeat('19',64),'hex'),'identity.mfa.enable',decode('07'||lpad(to_hex(n),30,'0'),'hex') FROM generate_series(1,4000) n;
ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims; ANALYZE identity_mfa.totp_factors;
ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers; ANALYZE identity.users;`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("populate skewed native creation-origin corpus", err)
	}
	var engine, columns, indexes string
	var commands, factors int
	if err := corpus.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE (table_schema,table_name) IN (('identity','commands'),('identity','identity_command_id_claims'),('identity_mfa','totp_factors'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','commands'),('identity','identity_command_id_claims'),('identity_mfa','totp_factors'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity_mfa.totp_factors)`).Scan(&engine, &columns, &indexes, &commands, &factors); err != nil || commands != 4002 || factors != 4001 {
		t.Fatal("unexpected query corpus", commands, factors, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s commands=%d factors=%d added_dense=3960 added_sparse=40 synthetic_output_bytes=256", engine, columns, indexes, commands, factors)
	t.Log("New statements, no predecessor. Actual source SQL with native typed binary bindings and ordinary planner; one discarded warmup and three warm samples. Corpus is uncommitted in a disposable transaction, each sample rolls back a savepoint. Admission tables are small; no cold-cache, contention, commit/durability, full native encryption, production-scale or full-worker throughput claim. Guarded UPDATE includes installed trigger execution; its actual native-admission statement is measured separately below.")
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
	probe := func(t *testing.T, sql string, args []any, want int, write bool) {
		t.Helper()
		codecs := pgtype.NewMap()
		values, oids, formats, err := encodeWorkParameters(codecs, args)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("SQL=%s binding_OIDs=%v binding_formats=%v", sql, oids, formats)
		for sample := range 4 {
			tx := begin(t)
			started := time.Now()
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			elapsed := time.Since(started)
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode actual TOTP output point plan", err)
			}
			assertTOTPEnrollmentOutputPointPlan(t, plans[0].Plan)
			if !write && plans[0].Plan.ActualRows*plans[0].Plan.ActualLoops != float64(want) {
				t.Fatal("point query selected foreign or absent custody")
			}
			if sample == 0 {
				t.Logf("discarded_warmup_server_ms=%g client_explain=%s", plans[0].ExecutionTime, elapsed)
			} else {
				t.Logf("sample=%d server_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g plan=%s", sample, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads, wire)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	sparse := make([]byte, 16)
	sparse[0], sparse[14], sparse[15] = 7, 0x0f, 0xa0 // n=4000
	missing := make([]byte, 16)
	missing[0] = 8
	for _, test := range []struct {
		name, tenant, user string
		key                []byte
		want               int
	}{
		{"dense", string(scope.TenantID), string(scope.UserID), key, 1},
		{"sparse", "totp-output-sparse", string(scope.UserID), sparse, 1},
		{"missing", string(scope.TenantID), string(scope.UserID), missing, 0},
		{"wrong-subject", string(scope.TenantID), "other-user", key, 0},
		{"foreign-tenant", "totp-output-sparse", string(scope.UserID), key, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			probe(t, lockUserAnonymizeTOTPEnrollmentOutputSQL, []any{test.tenant, test.key, test.user}, test.want, false)
		})
	}
	at := strings.Index(totpEnrollmentOutputDispositionSQL, "PERFORM 1 FROM identity_mfa.totp_factors f")
	if at < 0 {
		t.Fatal("native trigger admission statement is absent")
	}
	admissionSQL, _, found := strings.Cut(totpEnrollmentOutputDispositionSQL[at:], ";")
	if !found {
		t.Fatal("native trigger admission statement is unterminated")
	}
	admissionSQL = strings.NewReplacer("PERFORM 1", "SELECT 1", "OLD.tenant_id", "$1::text", "OLD.purpose", "$5::text", "OLD.command_id", "$2::bytea",
		"NEW.totp_enrollment_output_erased_cascade_id", "$3::text", "NEW.totp_enrollment_output_erased_generation", "$4::text::numeric").Replace(admissionSQL)
	t.Run("trigger-native-admission", func(t *testing.T) {
		probe(t, admissionSQL, []any{string(scope.TenantID), key, string(scope.CascadeID), "1", totpEnrollmentOutputPurpose}, 1, false)
	})
	t.Run("guarded-exact-erase", func(t *testing.T) {
		probe(t, eraseUserAnonymizeTOTPEnrollmentOutputSQL, []any{string(scope.TenantID), key, string(scope.CascadeID), "1"}, 0, true)
	})
	t.Run("marker-read", func(t *testing.T) {
		probe(t, readErasedTOTPEnrollmentOutputSQL, []any{string(scope.TenantID), key}, 1, false)
	})
	t.Run("public-stage-and-exact-retry", func(t *testing.T) {
		for sample := range 4 {
			tx := begin(t)
			for retry := range 2 {
				started := time.Now()
				got, err := StageUserAnonymizeTOTPEnrollmentOutputErasure(ctx, tx, scope, spec.Binding.CommandID, UserAnonymizeTOTPEnrollmentOutputSelection{Contract: testUserAnonymizeContracts()["identity/mfa"], RetentionPolicyVersion: 7})
				if err != nil || got.Status != UserAnonymizeTOTPEnrollmentOutputStaged {
					t.Fatal("owning operation failed on populated native corpus", got, err)
				}
				if sample != 0 {
					t.Logf("sample=%d exact_retry=%d full_stage_client=%s", sample, retry, time.Since(started))
				}
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func assertTOTPEnrollmentOutputPointPlan(t *testing.T, node scimStandaloneMappingPlanNode) {
	t.Helper()
	if node.Relation == "commands" || node.Relation == "identity_command_id_claims" || node.Relation == "totp_factors" {
		if node.NodeType != "ModifyTable" && (node.IndexName == "" || !strings.Contains(node.IndexCond, "command_id") ||
			node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1) {
			t.Errorf("native creation-origin point work escaped its unique key: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
		}
	}
	for _, child := range node.Plans {
		assertTOTPEnrollmentOutputPointPlan(t, child)
	}
}
