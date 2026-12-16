//go:build integration

package postgres

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePasswordChangeOutputMappingCandidatesNativePlans(t *testing.T) {
	for _, share := range []int{99, 1} {
		d := passwordChangeDiscoveryNativeDatabase(t, 19, 0, func(f unclaimedPasswordChangeRetirementNativeFixture, _ [][]byte) {
			// Existing native custody recipe; unrelated tenant/actor prefixes
			// and mostly unqualified mappings must not enlarge the raw page.
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT source.namespace,CASE WHEN mod(n,100)<$2 THEN source.tenant_id ELSE 'mapping-plan-neighbor' END,
 source.actor_id,source.actor_kind,source.method,source.route_id,decode('60'||lpad(to_hex(n),62,'0'),'hex'),
 decode('60'||lpad(to_hex(n),30,'0'),'hex'),source.fingerprint,source.fingerprint_key_version,source.safe_fields,
 CASE WHEN mod(n,100)=0 THEN source.request_preparation_identity END,
 CASE WHEN mod(n,100)=0 THEN source.request_preparation_ciphertext END
 FROM generate_series(1,4000) n CROSS JOIN identity.request_key_mappings source WHERE source.command_id=$1`,
				pgx.QueryExecModeSimpleProtocol, f.key, share); err != nil {
				t.Fatal("prepare representative native mapping prefixes", err)
			}
		})
		f := d.fixture
		if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE identity.request_key_mappings; ANALYZE identity.request_key_namespaces`); err != nil {
			t.Fatal(err)
		}
		var engine, indexes, columns string
		var mappings int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename='request_key_mappings'),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='identity' AND table_name='request_key_mappings'),
 (SELECT count(*) FROM identity.request_key_mappings)`).Scan(&engine, &indexes, &columns, &mappings); err != nil || mappings != 4021 {
			t.Fatal("native mapping corpus", mappings, err)
		}
		t.Logf("engine=%s columns=%s indexes=%s mappings=%d target_tenant_share=%d percent; most added mappings have no native preparation identity", engine, columns, indexes, mappings, share)
		t.Log("New metadata-only mapping query, no predecessor; existing primary-key prefix, bounded raw page before identity qualification. One discarded warmup, three warm custom/generic samples; excludes cold cache, concurrent service load, cryptography and durability. Raw plans remain private because index conditions contain key digests.")
		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			for _, variant := range []struct {
				name, tenant, actor string
				after               []byte
				limit               int32
			}{
				{"dense-prefix", string(f.scope.TenantID), string(f.scope.UserID), []byte{}, 32},
				{"sparse-prefix", "mapping-plan-neighbor", string(f.scope.UserID), []byte{}, 32},
				{"missing-user", string(f.scope.TenantID), "missing-mapping-user", []byte{}, 32},
				{"tail", string(f.scope.TenantID), string(f.scope.UserID), makeMappingPlanTail(), 2},
			} {
				for sample := range 4 {
					tx := beginPasswordChangeRetirementQuerySample(t, f, mode)
					args := []any{f.coordinator.requestKeys.Namespace, variant.tenant, variant.actor, variant.after, variant.limit, passwordChangeInputPreparationIdentity[:]}
					plan, _, elapsed, types, oids := probeHistoricalPhoneRetirementQuery(t, f.ctx, tx, listPasswordChangeOutputMappingCandidatesSQL, args)
					index, examined, loops := assertPasswordChangeOutputMappingPagePlan(t, plan, float64(variant.limit))
					if plan.Rows > float64(variant.limit) || plan.Loops != 1 {
						t.Fatal("mapping page exceeded raw bound")
					}
					if err := tx.Rollback(f.ctx); err != nil {
						t.Fatal(err)
					}
					if sample > 0 {
						t.Logf("mode=%s sample=%d case=%s SQL=%s typed_bindings=%v native_OIDs=%v client_explain=%s returned=%g mapping_index=%s mapping_examined=%g mapping_loops=%g", mode, sample, variant.name, listPasswordChangeOutputMappingCandidatesSQL, types, oids, elapsed, plan.Rows, index, examined, loops)
					}
				}
			}
			for sample := range 4 {
				tx := beginPasswordChangeRetirementQuerySample(t, f, mode)
				started := time.Now()
				selection := UserAnonymizePasswordChangeOutputSelection{Contract: f.selection.Contract, RetentionPolicyVersion: f.selection.RetentionPolicyVersion}
				page, err := f.coordinator.ListUserAnonymizePasswordChangeOutputMappingCandidates(f.ctx, tx, f.scope, selection, UserAnonymizePasswordChangeOutputMappingCursor{}, 32)
				elapsed := time.Since(started)
				if err != nil || page.Held || len(page.Originals) > 32 {
					t.Fatal("owning API bounded mapping read", err)
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				if sample > 0 {
					t.Logf("mode=%s sample=%d owning_API_before_rollback=%s candidates=%d more=%t", mode, sample, elapsed, len(page.Originals), page.More)
				}
			}
		}
	}
}

func makeMappingPlanTail() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 255
	}
	return key
}

func assertPasswordChangeOutputMappingPagePlan(t *testing.T, root phonePreparationRootPlanNode, limit float64) (string, float64, float64) {
	t.Helper()
	found := false
	var index string
	var examined, loops float64
	var inspect func(phonePreparationRootPlanNode)
	inspect = func(node phonePreparationRootPlanNode) {
		if node.Relation == "request_key_mappings" {
			found = true
			index, examined, loops = node.Index, (node.Rows+node.Removed+node.Rechecked)*node.Loops, node.Loops
			if node.Node != "Index Scan" && node.Node != "Index Only Scan" {
				t.Fatal("mapping discovery did not use indexed access")
			}
			if node.Index != "request_key_mappings_pkey" || node.Loops > 1 || node.Rows+node.Removed > limit {
				t.Fatal("mapping discovery escaped the bounded primary-key page")
			}
			for _, field := range []string{"namespace", "tenant_id", "actor_id", "actor_kind", "method", "route_id", "key_digest"} {
				if !strings.Contains(node.Condition, field) {
					t.Fatal("primary-key prefix omitted field", field)
				}
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	if !found {
		t.Fatal("mapping plan omitted native primary-key access")
	}
	return index, examined, loops
}
