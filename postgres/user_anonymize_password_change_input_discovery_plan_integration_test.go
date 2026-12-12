//go:build integration

package postgres

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Reuse the native custody corpus and native-parameter EXPLAIN decoder. These
// warm incremental samples do not claim cryptography, cold-cache throughput,
// concurrent service latency, durability or complete anonymization cost.
func TestUserAnonymizePasswordChangeUnclaimedInputDiscoveryQueriesAtScale(t *testing.T) {
	for _, distribution := range []struct {
		name       string
		percentage int32
	}{{"dense", 99}, {"sparse", 1}} {
		t.Run(distribution.name, func(t *testing.T) {
			d := passwordChangeDiscoveryNativeDatabase(t, 19, 16, func(f unclaimedPasswordChangeRetirementNativeFixture, _ [][]byte) {
				if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT source.namespace,CASE WHEN mod(n,100)<$2 THEN source.tenant_id ELSE 'discovery-plan-sparse' END,
 source.actor_id,source.actor_kind,source.method,source.route_id,decode('60'||lpad(to_hex(n),62,'0'),'hex'),
 decode('60'||lpad(to_hex(n),30,'0'),'hex'),source.fingerprint,source.fingerprint_key_version,source.safe_fields,
 source.request_preparation_identity,source.request_preparation_ciphertext
 FROM generate_series(1,4000) n CROSS JOIN identity.request_key_mappings source WHERE source.command_id=$1;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,route_id,fingerprint,fingerprint_key_version,safe_fields FROM identity.request_key_mappings
 WHERE command_id IN (SELECT decode('60'||lpad(to_hex(n),30,'0'),'hex') FROM generate_series(1,4000) n);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now()
 FROM identity.identity_command_id_claims WHERE command_id IN (SELECT decode('60'||lpad(to_hex(n),30,'0'),'hex') FROM generate_series(1,4000) n);
INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 SELECT tenant_id,command_id,purpose,$3,'discovery-plan-password',1,2,decode(repeat('03',32),'hex')
 FROM identity.commands WHERE command_id IN (SELECT decode('60'||lpad(to_hex(n),30,'0'),'hex') FROM generate_series(1,4000) n);
INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 SELECT 'discovery-plan-namespace-'||n,decode(lpad(to_hex(n),64,'0'),'hex') FROM generate_series(1,4000) n`, pgx.QueryExecModeSimpleProtocol, f.key, distribution.percentage, string(f.scope.UserID)); err != nil {
					t.Fatal("seed dense and sparse retained native discovery inputs", err)
				}
			})
			f := d.fixture
			if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE identity.request_key_mappings; ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands; ANALYZE identity.request_key_namespaces`); err != nil {
				t.Fatal(err)
			}
			var engine, columns, indexes string
			var mappings, claims, commands int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('request_key_mappings','identity_command_id_claims','commands','request_key_namespaces')),
 (SELECT string_agg(indexdef,'; ' ORDER BY tablename,indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename IN ('request_key_mappings','identity_command_id_claims','commands','request_key_namespaces')),
 (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.identity_command_id_claims),(SELECT count(*) FROM identity.commands)`).Scan(&engine, &columns, &indexes, &mappings, &claims, &commands); err != nil || mappings != 4021 || claims != 4018 || commands != 4002 {
				t.Fatal("unexpected native discovery corpus", mappings, claims, commands, err)
			}
			t.Logf("engine=%s columns=%s indexes=%s mappings=%d claims=%d commands=%d additional_live_committed_mappings=4000 additional_namespaces=4000 neighboring_tenant_share=%d percent; raw claimed page=16 later eligible page=3", engine, columns, indexes, mappings, claims, commands, distribution.percentage)
			t.Log("New query, no predecessor. Actual string,string,[]byte,int,string bindings with nonnil empty initial cursor; driver OIDs/binary encodability verified. Custom/generic plans, one discarded warmup and three warm EXPLAIN ANALYZE samples plus separate actual public calls. Setup and pool acquisition excluded. The query must bound raw live mappings before claim/journal classification; no broad relation scan, history walk or full-account sort is allowed.")
			before := f.snapshot(t, f.pool.Raw())
			cursor, err := base64.RawURLEncoding.Strict().DecodeString(string(d.after))
			if err != nil {
				t.Fatal(err)
			}
			last, err := base64.RawURLEncoding.Strict().DecodeString(string(d.originals[len(d.originals)-1]))
			if err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
				for _, variant := range []struct {
					name, tenant, actor string
					after               []byte
					limit               int
				}{
					{"initial-cap", string(f.scope.TenantID), string(f.scope.UserID), []byte{}, 17},
					{"bounded-claimed-page", string(f.scope.TenantID), string(f.scope.UserID), cursor, 17},
					{"cursor-tail", string(f.scope.TenantID), string(f.scope.UserID), last, 2},
					{"sparse-tenant", "discovery-plan-sparse", string(f.scope.UserID), []byte{}, 17},
					{"missing-user", string(f.scope.TenantID), "absent-discovery-user", []byte{}, 17},
					{"missing-tenant", "absent-discovery-tenant", string(f.scope.UserID), []byte{}, 17},
				} {
					for sample := range 4 {
						tx := beginPasswordChangeRetirementQuerySample(t, f, mode)
						args := []any{variant.tenant, variant.actor, variant.after, variant.limit, f.coordinator.requestKeys.Namespace}
						plan, raw, elapsed, types, oids := probeHistoricalPhoneRetirementQuery(t, f.ctx, tx, listPasswordChangeUnclaimedInputCandidatesSQL, args)
						assertPasswordChangeDiscoveryPagePlan(t, plan, variant.limit)
						var want int
						if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM (SELECT command_id FROM identity.request_key_mappings
 WHERE tenant_id=$1 AND actor_id=$2 AND actor_kind='user' AND method='POST' AND route_id='identity.password.change'
 AND request_preparation_ciphertext IS NOT NULL AND command_id>$3 ORDER BY command_id LIMIT $4) page`, variant.tenant, variant.actor, variant.after, variant.limit).Scan(&want); err != nil || plan.Rows != float64(want) || plan.Loops != 1 {
							t.Fatal("bounded discovery data query omitted raw live mappings", want, err)
						}
						if err := tx.Rollback(f.ctx); err != nil {
							t.Fatal(err)
						}
						if sample != 0 {
							t.Logf("mode=%s sample=%d case=%s SQL=%s typed_bindings=%v native_OIDs=%v client_explain=%s plan=%s", mode, sample, variant.name, listPasswordChangeUnclaimedInputCandidatesSQL, types, oids, elapsed, raw)
						}
					}
				}
				for sample := range 4 {
					tx := beginPasswordChangeRetirementQuerySample(t, f, mode)
					started := time.Now()
					got, err := f.coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(f.ctx, tx, f.scope, f.selection, d.after, 16, d.owner)
					elapsed := time.Since(started)
					// Neighboring retained inputs can lie between the original
					// cursor and seeded rows; the raw SQL plan above proves their
					// range bound independently of authenticated page membership.
					if err != nil || len(got.Originals) > 16 || got.Held {
						t.Fatal("actual public discovery violated its finite page", got, err)
					}
					if err := tx.Rollback(f.ctx); err != nil {
						t.Fatal(err)
					}
					if sample != 0 {
						t.Logf("mode=%s sample=%d actual_public_discovery_client=%s returned=%d more=%t", mode, sample, elapsed, len(got.Originals), got.More)
					}
				}
			}
			if f.snapshot(t, f.pool.Raw()) != before {
				t.Fatal("native query samples changed claims, retained input or pending admission")
			}
		})
	}
}

func assertPasswordChangeDiscoveryPagePlan(t *testing.T, root phonePreparationRootPlanNode, rawLimit int) {
	t.Helper()
	seenMappings := false
	var visit func(phonePreparationRootPlanNode)
	visit = func(node phonePreparationRootPlanNode) {
		if node.Node == "Sort" && node.Rows*node.Loops > float64(rawLimit) {
			t.Fatalf("discovery sorted beyond its raw page: rows=%g loops=%g", node.Rows, node.Loops)
		}
		switch node.Relation {
		case "request_key_mappings":
			seenMappings = true
			if node.Node != "Index Scan" && node.Node != "Index Only Scan" || node.Index != "request_key_mappings_password_change_live_input" ||
				!strings.Contains(node.Condition, "tenant_id") || !strings.Contains(node.Condition, "actor_id") || !strings.Contains(node.Condition, "command_id") ||
				node.Rows+node.Removed+node.Rechecked > float64(rawLimit) || node.Loops > 1 || node.Searches != nil && *node.Searches > 1 {
				t.Fatalf("discovery traversed beyond one native live-input range: relation=%s node=%s index=%s condition=%s rows=%g loops=%g", node.Relation, node.Node, node.Index, node.Condition, node.Rows+node.Removed+node.Rechecked, node.Loops)
			}
		case "identity_command_id_claims", "commands", "request_key_namespaces":
			key := "command_id"
			if node.Relation == "request_key_namespaces" {
				key = "namespace"
			}
			if node.Node != "Index Scan" && node.Node != "Index Only Scan" || !strings.Contains(node.Condition, key) ||
				node.Rows+node.Removed+node.Rechecked > 1 || node.Loops > float64(rawLimit) || node.Searches != nil && *node.Searches > float64(rawLimit) {
				t.Fatalf("discovery classified outside bounded native keys: relation=%s node=%s index=%s condition=%s rows=%g loops=%g", node.Relation, node.Node, node.Index, node.Condition, node.Rows+node.Removed+node.Rechecked, node.Loops)
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	if !seenMappings {
		t.Fatal("discovery plan omitted its bounded native live-input source")
	}
}
