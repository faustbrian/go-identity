//go:build integration

package postgres

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestTOTPUnattachedEnrollmentOutputQueriesAtScale(t *testing.T) {
	f, owner, _ := settledTOTPUnattachedOutputFixture(t)
	installTOTPUnattachedOutputHistory(t, f.ctx, f.pool)
	if _, err := f.pool.Raw().Exec(f.ctx, totpAbortedDiscoveryScaleSQL, pgx.QueryExecModeSimpleProtocol,
		string(f.scope.TenantID), string(f.scope.UserID), f.coordinator.requestKeys.Namespace); err != nil {
		t.Fatal("populate existing skewed primary-key corpus", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('6e'||lpad(to_hex(n),30,'0'),'hex'),$1,'identity.user.anonymize',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,2000) n
 RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now() FROM claims;
 ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands;`, pgx.QueryExecModeSimpleProtocol, string(f.scope.TenantID)); err != nil {
		t.Fatal("populate same-tenant original anonymization history", err)
	}
	var engine, indexes string
	var commands, mappings int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','commands'),('identity','identity_command_id_claims'),('identity_mfa','totp_factors'))),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.request_key_mappings)`).Scan(&engine, &indexes, &commands, &mappings); err != nil || commands != 14003 || mappings != 12002 {
		t.Fatal("output query corpus differs from declared scale", commands, mappings, err)
	}
	t.Logf("engine=%s indexes=%s commands=%d mappings=%d; new point operations without predecessor; actual update and trigger admission measured separately from full authenticated stage", engine, indexes, commands, mappings)
	key, _ := base64.RawURLEncoding.DecodeString(string(f.originals[0]))
	marker := strconv.FormatUint(f.scope.Generation, 10)
	start := strings.Index(totpUnattachedEnrollmentOutputGuardBody, " PERFORM 1 FROM")
	end := strings.Index(totpUnattachedEnrollmentOutputGuardBody, " IF NOT FOUND")
	if start < 0 || end <= start {
		t.Fatal("native trigger admission statement missing")
	}
	guard := strings.NewReplacer("PERFORM 1", "SELECT 1", "OLD.tenant_id", "$1::text", "OLD.command_id", "$2::bytea", "OLD.purpose", "'identity.mfa.enable'",
		"NEW.totp_unattached_enrollment_output_erased_cascade_id", "$3::text", "NEW.totp_unattached_enrollment_output_erased_generation", "$4::text::numeric").Replace(totpUnattachedEnrollmentOutputGuardBody[start:end])
	for _, target := range []struct {
		name, sql string
		args      []any
		rows      float64
	}{
		{"journal", lockTOTPUnattachedEnrollmentOutputSQL, []any{key, string(f.scope.TenantID)}, 1},
		{"journal-miss", lockTOTPUnattachedEnrollmentOutputSQL, []any{totpAbortedDiscoveryScaleKey(13000), string(f.scope.TenantID)}, 0},
		{"journal-foreign", lockTOTPUnattachedEnrollmentOutputSQL, []any{key, "absent"}, 0},
		{"optional-marker", readTOTPUnattachedEnrollmentOutputDispositionSQL, []any{key, string(f.scope.TenantID)}, 1},
		{"current-admission-trigger", guard, []any{string(f.scope.TenantID), key, string(f.scope.CascadeID), marker}, 1},
		{"guarded-update", eraseTOTPUnattachedEnrollmentOutputSQL, []any{key, string(f.scope.TenantID), string(f.scope.CascadeID), marker}, 0},
	} {
		for sample := range 4 {
			tx := f.begin(t)
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, target.args)
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+target.sql, values, oids, formats, nil))
			wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
			var plans []scimStandaloneMappingPlan
			if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 || plans[0].Plan.ActualRows != target.rows {
				t.Fatal("native output query returned wrong rows", err)
			}
			clear(wire)
			assertTOTPEnrollmentOutputPointPlan(t, plans[0].Plan)
			if sample != 0 {
				var describe func(scimStandaloneMappingPlanNode)
				describe = func(n scimStandaloneMappingPlanNode) {
					if n.Relation != "" {
						t.Logf("case=%s relation=%s access=%s index=%s rows_per_loop=%g removed_per_loop=%g loops=%g shared_hits=%g shared_reads=%g indexed_command=%t indexed_tenant=%t", target.name, n.Relation, n.NodeType, n.IndexName, n.ActualRows, n.Removed, n.ActualLoops, n.SharedHits, n.SharedReads, strings.Contains(n.IndexCond, "command_id"), strings.Contains(n.IndexCond, "tenant_id"))
					}
					for _, child := range n.Plans {
						describe(child)
					}
				}
				describe(plans[0].Plan)
				t.Logf("case=%s sample=%d SQL=%s OIDs=%v formats=%v server_ms=%g client_explain=%s; commands/claims/native-factor work recursively bounded to1 row; values withheld", target.name, sample, target.sql, oids, formats, plans[0].ExecutionTime, time.Since(started))
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	selection := UserAnonymizeTOTPEnrollmentOutputSelection{Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion}
	for sample := range 4 {
		tx := f.begin(t)
		for retry := range 2 {
			started := time.Now()
			got, err := f.coordinator.StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure(f.ctx, tx, f.scope, f.originals[0], selection, owner)
			if err != nil || got != UserAnonymizeTOTPUnattachedEnrollmentOutputStaged {
				t.Fatal("populated actual output erasure or exact retry failed", got, err)
			}
			if sample != 0 {
				t.Logf("full stage sample=%d exact_retry=%d client=%s; warm isolated12002 mappings/14003 journals including2000 same-tenant anonymizations, current admission and guarded write included; one discarded warmup, no production/cold-cache/native-crypto/concurrent-load claim", sample, retry, time.Since(started))
			}
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
}
