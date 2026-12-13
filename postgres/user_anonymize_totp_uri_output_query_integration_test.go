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

func TestUserAnonymizeTOTPURIOutputQueriesAtScale(t *testing.T) {
	ctx, pool, scope, key := totpURIOutputMigrationDatabase(t)
	installTOTPURIOutputMigration(t, ctx, pool)
	corpus, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(corpus) }()
	var enrollmentKey []byte
	if err := corpus.QueryRow(ctx, `SELECT created_command_id FROM identity_mfa.totp_factors
 WHERE tenant_id=$1 AND reveal_command_id=$2`, string(scope.TenantID), key).Scan(&enrollmentKey); err != nil {
		t.Fatal("load separate native enrollment origin", err)
	}
	// Each synthetic factor retains both foreign keys: enrollment and reveal
	// are different commands. Only the original has matching encoded custody
	// and a lawful pending cascade; copied bytes are not additional authority.
	if _, err := corpus.Exec(ctx, `WITH corpus AS (
 SELECT decode(p.prefix||lpad(to_hex(g),30,'0'),'hex') command_id,
 CASE WHEN g<=5940 THEN $1 ELSE 'uri-plan-sparse' END tenant_id,p.original
 FROM generate_series(1,6000) g CROSS JOIN (VALUES('f5',$2::bytea),('f6',$3::bytea)) p(prefix,original))
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT n.command_id,n.tenant_id,k.purpose,k.fingerprint,k.fingerprint_key_version,k.safe_fields
 FROM corpus n JOIN identity.identity_command_id_claims k ON k.command_id=n.original;
WITH corpus AS (
 SELECT decode(p.prefix||lpad(to_hex(g),30,'0'),'hex') command_id,
 CASE WHEN g<=5940 THEN $1 ELSE 'uri-plan-sparse' END tenant_id,p.original
 FROM generate_series(1,6000) g CROSS JOIN (VALUES('f5',$2::bytea),('f6',$3::bytea)) p(prefix,original))
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,
 preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 SELECT n.command_id,n.tenant_id,c.purpose,c.state,c.generation,c.attempt,n.command_id,c.lease_until,
 c.heartbeat_at,c.created_at,c.updated_at,c.result_version,c.terminal_class,c.result,c.terminal_at,c.command_plan,c.preparation_profile,
 c.preparation_started_generation,c.preparation_ciphertext_generation,c.preparation_ciphertext,c.preparation_declaration
 FROM corpus n JOIN identity.commands c ON c.command_id=n.original;
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,encrypted_secret,created_purpose,created_command_id,
 row_version,reveal_consumed,reveal_command_id,reveal_before_version)
 SELECT CASE WHEN g<=5940 THEN $1 ELSE 'uri-plan-sparse' END,'uri-plan-user-'||g::text,'uri-plan-factor-'||g::text,
 1,decode(repeat('19',64),'hex'),'identity.mfa.enable',decode('f5'||lpad(to_hex(g),30,'0'),'hex'),
 2,true,decode('f6'||lpad(to_hex(g),30,'0'),'hex'),1 FROM generate_series(1,6000) g;
ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims; ANALYZE identity_mfa.totp_factors;
ANALYZE identity.users; ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers;`,
		pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), enrollmentKey, key); err != nil {
		t.Fatal("populate skewed native reveal-origin corpus without weakening foreign keys", err)
	}
	var engine, columns, indexes string
	var commands, claims, factors int
	if err := corpus.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE (table_schema,table_name) IN (('identity','commands'),('identity','identity_command_id_claims'),('identity_mfa','totp_factors'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','commands'),('identity','identity_command_id_claims'),('identity_mfa','totp_factors'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM identity_mfa.totp_factors)`).Scan(&engine, &columns, &indexes, &commands, &claims, &factors); err != nil || commands != 12003 || claims != 12003 || factors != 6001 {
		t.Fatal("unexpected URI query corpus", commands, claims, factors, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s commands=%d claims=%d factors=%d added_dense_factors=5940 added_sparse_factors=60", engine, columns, indexes, commands, claims, factors)
	t.Log("New exact-reveal statements, no predecessor. Native text/bytea binary bindings and ordinary planner; one discarded warmup and three warm samples, normal execution separate from EXPLAIN. Synthetic native key shapes and copied row widths, opaque noncredential bytes, small admission tables. No genuine reveal/encryption, cold-cache, contention, commit/durability, production-scale or full-worker throughput claim. Corpus is uncommitted; every timing sample rolls back a borrowed savepoint.")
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
			assertTOTPURIOutputPointPlan(t, plan.Plan)
			if plan.Plan.ActualRows*plan.Plan.ActualLoops != float64(want) {
				t.Fatal("exact URI read selected foreign or absent custody")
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
				t.Fatal("normal URI read changed cardinality", count, err)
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
	sparse[0], sparse[14], sparse[15] = 0xf6, 0x17, 0x70 // ordinal 6000
	missing := make([]byte, 16)
	missing[0] = 0xf7
	for _, test := range []struct {
		name, tenant, user string
		key                []byte
		want, wantMarker   int
	}{
		{"dense", string(scope.TenantID), string(scope.UserID), key, 1, 1},
		{"sparse", "uri-plan-sparse", "uri-plan-user-6000", sparse, 1, 1},
		{"missing", string(scope.TenantID), string(scope.UserID), missing, 0, 0},
		{"wrong-subject", string(scope.TenantID), "other-user", key, 0, 1},
		{"foreign-tenant", "uri-plan-sparse", string(scope.UserID), key, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			probe(t, lockUserAnonymizeTOTPURIOutputSQL, []any{test.tenant, test.key, test.user}, test.want)
			probe(t, readErasedTOTPURIOutputSQL, []any{test.tenant, test.key}, test.wantMarker)
		})
	}
	admissionAt := strings.Index(totpURIOutputDispositionSQL, "PERFORM 1 FROM identity_mfa.totp_factors f")
	if admissionAt < 0 {
		t.Fatal("native URI guard admission is absent")
	}
	admissionSQL, _, found := strings.Cut(totpURIOutputDispositionSQL[admissionAt:], "\n IF NOT FOUND THEN")
	if !found {
		t.Fatal("native URI guard admission is unterminated")
	}
	admissionSQL = strings.TrimSuffix(strings.TrimSpace(admissionSQL), ";")
	admissionSQL = strings.NewReplacer("PERFORM 1", "SELECT 1", "OLD.tenant_id", "$1::text", "OLD.purpose", "$5::text", "OLD.command_id", "$2::bytea",
		"NEW.totp_uri_output_erased_cascade_id", "$3::text", "NEW.totp_uri_output_erased_generation", "$4::text::numeric").Replace(admissionSQL)
	t.Run("trigger-native-admission", func(t *testing.T) {
		probe(t, admissionSQL, []any{string(scope.TenantID), key, string(scope.CascadeID), "1", totpURIOutputPurpose}, 1)
	})
	t.Run("guarded-update-marker-and-owning-operation", func(t *testing.T) {
		for sample := range 4 {
			tx := begin(t)
			args := []any{string(scope.TenantID), key, string(scope.CascadeID), "1"}
			if _, err := tx.Exec(ctx, `SAVEPOINT uri_explain`); err != nil {
				t.Fatal(err)
			}
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, args)
			if err != nil || !slices.Equal(oids, []uint32{pgtype.TextOID, pgtype.ByteaOID, pgtype.TextOID, pgtype.TextOID}) || slices.Contains(formats, int16(0)) {
				t.Fatal("URI update lost native text/bytea binary bindings", err)
			}
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx,
				"EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+eraseUserAnonymizeTOTPURIOutputSQL, values, oids, formats, nil))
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
				t.Fatal("decode native URI update and guard timing", err)
			}
			assertTOTPURIOutputPointPlan(t, plans[0].Plan)
			guardCalls := float64(0)
			for _, trigger := range plans[0].Triggers {
				if trigger.Name == "identity_totp_uri_output_disposition_update" {
					guardCalls += trigger.Calls
				}
			}
			if guardCalls != 1 || plans[0].ExecutionTime > 1000 {
				t.Fatal("URI update did not execute exactly one bounded native guard", guardCalls, plans[0].ExecutionTime)
			}
			if sample > 0 {
				t.Logf("warm_sample=%d SQL=%s Go_bindings=string,[]byte,string,string OIDs=%v binary_format=1 guarded_plan=%s", sample, eraseUserAnonymizeTOTPURIOutputSQL, oids, wire)
			}
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT uri_explain`); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			tag, err := tx.Exec(ctx, eraseUserAnonymizeTOTPURIOutputSQL, args...)
			elapsed := time.Since(started)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("normal URI guarded update did not affect exactly the original", tag.RowsAffected(), err)
			}
			var cascade, generation string
			if err := tx.QueryRow(ctx, readErasedTOTPURIOutputSQL, string(scope.TenantID), key).Scan(&cascade, &generation); err != nil || cascade != string(scope.CascadeID) || generation != "1" {
				t.Fatal("URI update did not retain the exact marker", err)
			}
			if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT uri_explain`); err != nil {
				t.Fatal(err)
			}
			started = time.Now()
			original := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
			result, err := StageUserAnonymizeTOTPURIOutputErasure(ctx, tx, scope, original,
				UserAnonymizeTOTPURIOutputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7})
			if err != nil || result.Status != UserAnonymizeTOTPURIOutputStaged {
				t.Fatal("normal owning URI operation failed on populated lawful scope", result, err)
			}
			if sample > 0 {
				t.Logf("warm_sample=%d client_normal_guarded_update=%s affected_rows=1 client_full_stage=%s; one admission, one locked reveal-origin read and at most one update, no discovery", sample, elapsed, time.Since(started))
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func assertTOTPURIOutputPointPlan(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	assertOTPReplacementOutputPointPlan(t, root)
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation == "totp_factors" && !strings.Contains(node.IndexCond, "reveal_command_id") {
			t.Errorf("URI origin lookup lost its exact native reveal index: %s", node.IndexCond)
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if root.SharedHits+root.SharedReads > 256 {
		t.Error("URI point query exceeded the existing 256 root shared-buffer access budget")
	}
}
