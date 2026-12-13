//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Reuse the native custody fixture and existing typed EXPLAIN decoder. All
// extra rows and every measured write remain in one rolled-back transaction.
func totpAbortedEnrollmentOutputPointQueryProof(t *testing.T, ctx context.Context, corpus pgx.Tx, key []byte, c *Coordinator, scope UserAnonymizeCascadeScope, selection UserAnonymizeTOTPEnrollmentOutputSelection, owner *totpAbortedEnrollmentOwner) {
	t.Helper()
	if _, err := corpus.Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('0d'||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN n<=1960 THEN $1 ELSE 'totp-aborted-sparse' END,
 'identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,2000) n
 RETURNING command_id,tenant_id,purpose)
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,
 preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 SELECT command_id,tenant_id,purpose,'committed',3,3,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),
 decode('a0','hex'),4,2,2,decode(repeat('5a',256),'hex'),decode('a0','hex') FROM claims;
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,encrypted_secret,created_purpose,created_command_id)
 SELECT CASE WHEN n<=1960 THEN $1 ELSE 'totp-aborted-sparse' END,$2,
 rtrim(translate(encode(decode('0d'||lpad(to_hex(n),30,'0'),'hex'),'base64'),'+/','-_'),'='),
 1,decode(repeat('19',64),'hex'),'identity.mfa.enable',decode('0d'||lpad(to_hex(n),30,'0'),'hex') FROM generate_series(1,2000) n;
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT $3,CASE WHEN n<=1960 THEN $1 ELSE 'totp-aborted-sparse' END,$2,'user','POST','identity.mfa.enable',
 decode(lpad(to_hex(n),64,'0'),'hex'),decode('0d'||lpad(to_hex(n),30,'0'),'hex'),decode(repeat('01',32),'hex'),1,decode('a0','hex'),
 decode(repeat('02',32),'hex'),decode(repeat('03',256),'hex') FROM generate_series(1,2000) n;
ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands; ANALYZE identity_mfa.totp_factors;
ANALYZE identity.request_key_mappings; ANALYZE identity.request_key_namespaces;`, pgx.QueryExecModeSimpleProtocol,
		string(scope.TenantID), string(scope.UserID), c.requestKeys.Namespace); err != nil {
		t.Fatal("populate fixed skewed point-query corpus", err)
	}
	var engine, columns, indexes string
	var commands, factors, mappings int
	if err := corpus.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE (table_schema,table_name) IN (('identity','commands'),('identity','identity_command_id_claims'),('identity','request_key_mappings'),('identity_mfa','totp_factors'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','commands'),('identity','identity_command_id_claims'),('identity','request_key_mappings'),('identity_mfa','totp_factors'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity_mfa.totp_factors),(SELECT count(*) FROM identity.request_key_mappings)`).Scan(
		&engine, &columns, &indexes, &commands, &factors, &mappings); err != nil || commands != 2004 || factors != 2001 || mappings != 2002 {
		t.Fatal("unexpected point-query context", commands, factors, mappings, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s commands=%d factors=%d mappings=%d added_dense=1960 added_sparse=40 synthetic_output_bytes=256", engine, columns, indexes, commands, factors, mappings)
	t.Log("New PK queries without a predecessor. Fixed warm synthetic PostgreSQL corpus; no production-volume, cold-cache, concurrency, commit-durability or native-cryptography throughput claim. One first execution then three warm samples, ordinary planner and typed driver parameters; actual guarded UPDATE runs and rolls back each sample. Root admission/catalog checks are small. Owning stage and exact retry are measured separately.")
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := corpus.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'`); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	probe := func(name, sql string, args []any, want int, write bool) {
		t.Helper()
		codecs := pgtype.NewMap()
		values, oids, formats, err := encodeWorkParameters(codecs, args)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("case=%s SQL=%s binding_OIDs=%v binding_formats=%v", name, sql, oids, formats)
		for sample := range 4 {
			tx := begin()
			started := time.Now()
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			elapsed := time.Since(started)
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode native point plan", err)
			}
			assertTOTPEnrollmentOutputPointPlan(t, plans[0].Plan)
			var inspectMapping func(scimStandaloneMappingPlanNode)
			inspectMapping = func(node scimStandaloneMappingPlanNode) {
				if node.Relation == "request_key_mappings" && (node.NodeType != "Index Scan" || node.PlanRows > 1 || !strings.Contains(node.IndexCond, "command_id")) {
					t.Fatal("mapping point lookup lost unique command bound")
				}
				for _, child := range node.Plans {
					inspectMapping(child)
				}
			}
			inspectMapping(plans[0].Plan)
			if !write && plans[0].Plan.ActualRows*plans[0].Plan.ActualLoops != float64(want) {
				t.Fatal("point query selected wrong result count")
			}
			t.Logf("case=%s sample=%d server_ms=%g client_explain=%s plan=%s", name, sample, plans[0].ExecutionTime, elapsed, wire)
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	sparse := make([]byte, 16)
	sparse[0], sparse[14], sparse[15] = 13, 7, 208 // n=2000
	missing := make([]byte, 16)
	missing[0] = 14
	for _, point := range []struct {
		name, tenant string
		key          []byte
		want         int
	}{
		{"dense", string(scope.TenantID), key, 1}, {"sparse", "totp-aborted-sparse", sparse, 1}, {"absent", string(scope.TenantID), missing, 0}, {"foreign", "totp-aborted-sparse", key, 0},
	} {
		claimWant := point.want
		if point.name == "foreign" {
			claimWant = 1
		} // The global claim is not tenant-filtered.
		probe(point.name+"-claim", lockTOTPAbortedEnrollmentOutputClaimSQL, []any{point.key}, claimWant, false)
		probe(point.name+"-journal", lockTOTPAbortedEnrollmentOutputJournalSQL, []any{point.key, point.tenant}, point.want, false)
		probe(point.name+"-mapping", lockTOTPAbortedEnrollmentOutputMappingSQL, []any{point.key, point.tenant, c.requestKeys.Namespace}, point.want, false)
	}
	probe("marker", readErasedTOTPAbortedEnrollmentOutputSQL, []any{string(scope.TenantID), key}, 1, false)
	probe("guarded-disposition", eraseTOTPAbortedEnrollmentOutputSQL, []any{key, string(scope.TenantID), string(scope.CascadeID), "1"}, 0, true)
	for sample := range 4 {
		tx := begin()
		for retry := range 2 {
			started := time.Now()
			got, err := c.StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(ctx, tx, scope, owner.original.CommandID, selection, owner)
			if err != nil || got != UserAnonymizeTOTPAbortedEnrollmentOutputStaged {
				t.Fatal("owning operation failed on populated native corpus", got, err)
			}
			t.Logf("stage_sample=%d exact_retry=%d full_stage_client=%s", sample, retry, time.Since(started))
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
