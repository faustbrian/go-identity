//go:build integration

package postgres

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Reuse existing bounded corpus setup and actual pgx binary-bind/EXPLAIN probe.
// New exact-key SQL has no predecessor; measure its incremental warm isolated
// cost and complete staged operation, not production throughput or durability.
func TestPasswordChangeAbortedCustodyQueriesAtScale(t *testing.T) {
	for _, percentage := range []int32{1, 99} {
		f := passwordChangeAbortedCustodyNativeDatabase(t, false)
		populateHistoricalPhoneRetirementQueryNeighbors(t, historicalPhoneRetirementNativeFixture{pool: f.pool, scope: f.scope}, percentage)
		populatePasswordChangeRetirementQueryInputs(t, f, percentage)
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		f.ctx = ctx
		var engine, schema, indexes string
		var claims, commands, mappings int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('commands','identity_command_id_claims','request_key_mappings','request_key_namespaces','users','user_anonymize_cascades','user_anonymize_consumers')),
 (SELECT string_agg(indexdef,'; ' ORDER BY tablename,indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename IN ('commands','identity_command_id_claims','request_key_mappings','request_key_namespaces','users','user_anonymize_cascades','user_anonymize_consumers')),
 (SELECT count(*) FROM identity.identity_command_id_claims),(SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.request_key_mappings)`).Scan(&engine, &schema, &indexes, &claims, &commands, &mappings); err != nil {
			t.Fatal(err)
		}
		t.Logf("engine=%s schema=%s indexes=%s claims=%d commands=%d mappings=%d tenant_percentage=%d; synthetic warm rollback-isolated evidence, not production distribution", engine, schema, indexes, claims, commands, mappings, percentage)
		missing := make([]byte, 16)
		missing[0] = 0xfe
		admissionSQL := strings.NewReplacer("=original", "=$1", "=marker", "=$2").Replace(passwordChangeAbortedCustodyAdmittedSQL)
		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			for sample := range 4 {
				func() {
					tx := beginPasswordChangeRetirementQuerySample(t, f, mode)
					defer func() { _ = rollbackPreparation(tx) }()
					probe := func(name, sql string, args []any, expectedRows float64) {
						plan, raw, elapsed, types, oids := probeHistoricalPhoneRetirementQuery(t, ctx, tx, sql, args)
						if plan.Rows != expectedRows {
							t.Fatalf("%s returned wrong rows: %s", name, raw)
						}
						if sql != passwordChangeAbortedCustodyStorageSQL {
							assertHistoricalPhoneRetirementPointAccess(t, plan)
						}
						if sample != 0 {
							t.Logf("tenant_percentage=%d mode=%s sample=%d name=%s SQL=%s typed_bindings=%v native_OIDs=%v client_explain=%s plan=%s", percentage, mode, sample, name, sql, types, oids, elapsed, raw)
						}
					}
					probe("claim-hit", lockPasswordChangeAbortedCustodyClaimSQL, []any{f.key}, 1)
					probe("claim-miss", lockPasswordChangeAbortedCustodyClaimSQL, []any{missing}, 0)
					if _, err := LockUserAnonymizeConsumerAdmission(ctx, tx, f.scope, f.selection); err != nil {
						t.Fatal(err)
					}
					probe("journal-hit", lockPasswordChangeAbortedCustodyJournalSQL, []any{f.key, string(f.scope.TenantID)}, 1)
					probe("journal-foreign-tenant", lockPasswordChangeAbortedCustodyJournalSQL, []any{f.key, "absent-tenant"}, 0)
					probe("journal-miss", lockPasswordChangeAbortedCustodyJournalSQL, []any{missing, string(f.scope.TenantID)}, 0)
					probe("mapping-hit", lockPasswordChangeAbortedCustodyMappingSQL, []any{f.key, string(f.scope.TenantID), f.coordinator.requestKeys.Namespace, true}, 1)
					probe("mapping-miss", lockPasswordChangeAbortedCustodyMappingSQL, []any{missing, string(f.scope.TenantID), f.coordinator.requestKeys.Namespace, true}, 0)
					probe("guard-body-hit", admissionSQL, []any{f.key, f.marker}, 1)
					probe("guard-body-miss", admissionSQL, []any{missing, f.marker}, 1)
					probe("storage-readiness", passwordChangeAbortedCustodyStorageSQL, passwordChangeAbortedCustodyReadinessBodies(), 1)
					probe("output-miss", erasePasswordChangeAbortedCustodyOutputSQL, []any{missing, string(f.scope.TenantID), string(f.scope.CascadeID), "1"}, 0)
					probe("output-hit-with-guard", erasePasswordChangeAbortedCustodyOutputSQL, []any{f.key, string(f.scope.TenantID), string(f.scope.CascadeID), "1"}, 0)
					probe("input-hit-with-guard", erasePasswordChangeRetirementInputSQL, []any{f.key, f.marker, string(f.scope.TenantID)}, 0)
					if _, err := tx.Exec(ctx, "SET CONSTRAINTS identity.password_change_aborted_custody_requires_erasure IMMEDIATE"); err != nil {
						t.Fatal("measure exact deferred closure", err)
					}
					probe("mapping-repeat-no-ciphertext", lockPasswordChangeAbortedCustodyMappingSQL, []any{f.key, string(f.scope.TenantID), f.coordinator.requestKeys.Namespace, false}, 1)
				}()
				func() {
					tx := beginPasswordChangeRetirementQuerySample(t, f, mode)
					defer func() { _ = rollbackPreparation(tx) }()
					start := time.Now()
					if got, err := f.coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(ctx, tx, f.scope, f.selection, f.original, f.owner); err != nil || got != UserAnonymizePasswordChangeAbortedCustodyErasureStaged {
						t.Fatal("measure actual native staging", got, err)
					}
					if _, err := tx.Exec(ctx, "SET CONSTRAINTS identity.password_change_aborted_custody_requires_erasure IMMEDIATE"); err != nil {
						t.Fatal(err)
					}
					passwordChangeAbortedCustodyAssertStaged(t, f, tx)
					if sample != 0 {
						t.Logf("tenant_percentage=%d mode=%s sample=%d complete_actual_native_stage_and_deferred_guard_client=%s; excludes setup, pool acquisition, cold cache, durable commit and competing load", percentage, mode, sample, time.Since(start))
					}
				}()
			}
		}
	}
}
