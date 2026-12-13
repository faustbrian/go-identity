//go:build integration

package postgres

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Measure warm query access separately from the end-to-end native behavior.
// A dense page of neighboring commands must not turn any owner lookup into
// a table scan, including the absence check against native replacements.
func TestPasswordChangeAbortedCustodyDiscoveryQueriesAtScale(t *testing.T) {
	for _, distribution := range []struct {
		name  string
		share int32
	}{{"sparse", 1}, {"dense", 99}} {
		t.Run(distribution.name, func(t *testing.T) {
			d := passwordChangeAbortedDiscoveryNativeDatabase(t, 19, 16, nil)
			f := d.fixture
			// The published creation fence forbids inserting post-suspension
			// material for the target. Seed retained peers under this active
			// neighbor and its namesake in another tenant instead.
			neighbors := f
			neighbors.scope.UserID = "custody-query-neighbor"
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES($1,$2,'active',1),('password-retirement-query-other',$2,'active',1)`, string(f.scope.TenantID), string(neighbors.scope.UserID)); err != nil {
				t.Fatal("seed active same-route neighbor identities", err)
			}
			populatePasswordChangeRetirementQueryInputs(t, neighbors, distribution.share)
			if _, err := f.pool.Raw().Exec(f.ctx, `WITH roots AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,route_id,fingerprint,fingerprint_key_version,safe_fields
 FROM identity.request_key_mappings WHERE command_id IN (SELECT decode('60'||lpad(to_hex(n),30,'0'),'hex') FROM generate_series(1,4000) n)
 RETURNING command_id,tenant_id,purpose
 ), committed AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now() FROM roots
 RETURNING command_id,tenant_id,purpose
 ) INSERT INTO identity_password.replacements(tenant_id,command_id,purpose,user_id,credential_id,before_version,after_version,binding_digest)
 SELECT tenant_id,command_id,purpose,$1,'custody-plan-password',1,2,decode(repeat('03',32),'hex') FROM committed;
 INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 SELECT 'custody-discovery-query-'||n,decode(lpad(to_hex(n),64,'0'),'hex') FROM generate_series(1,4000) n;
 ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands; ANALYZE identity.request_key_namespaces; ANALYZE identity_password.replacements`, pgx.QueryExecModeSimpleProtocol, string(neighbors.scope.UserID)); err != nil {
				t.Fatal("seed retained command and replacement neighbors", err)
			}
			cursor, err := base64.RawURLEncoding.Strict().DecodeString(string(d.originals[15]))
			if err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
				for _, q := range []struct {
					name, actor string
					cursor      []byte
					limit       int
					want        float64
				}{
					{"first", string(f.scope.UserID), []byte{}, 17, 17},
					{"continued", string(f.scope.UserID), cursor, 3, 3},
					{"bounded-neighbor", string(neighbors.scope.UserID), []byte{}, 17, 17},
					{"missing", "missing-custody-query-user", []byte{}, 17, 0},
				} {
					t.Run(mode+"/"+q.name, func(t *testing.T) {
						for sample := range 4 {
							func() {
								tx := beginPasswordChangeRetirementQuerySample(t, f, mode)
								defer func() { _ = rollbackPreparation(tx) }()
								args := []any{string(f.scope.TenantID), q.actor, q.cursor, q.limit, f.coordinator.requestKeys.Namespace}
								plan, raw, elapsed, types, oids := probeHistoricalPhoneRetirementQuery(t, f.ctx, tx, listPasswordChangeAbortedCustodyCandidatesSQL, args)
								if plan.Rows != q.want || plan.Loops != 1 {
									t.Fatalf("expected bounded raw page of %.0f rows, got %.0f", q.want, plan.Rows)
								}
								assertPasswordChangeDiscoveryPagePlan(t, plan, q.limit)
								assertPasswordChangeCustodyReplacementProbe(t, plan, q.limit)
								if sample != 0 {
									t.Logf("4000 neighbors, sample=%d typed_bindings=%v native_OIDs=%v client_explain=%s plan=%s", sample, types, oids, elapsed, raw)
								}
							}()
						}
					})
				}
			}
		})
	}
}

func assertPasswordChangeCustodyReplacementProbe(t *testing.T, root phonePreparationRootPlanNode, rawLimit int) {
	t.Helper()
	seen := false
	var walk func(phonePreparationRootPlanNode)
	walk = func(node phonePreparationRootPlanNode) {
		if node.Relation == "replacements" {
			seen = true
			if node.Node != "Index Scan" && node.Node != "Index Only Scan" || !strings.Contains(node.Condition, "tenant_id") || !strings.Contains(node.Condition, "command_id") ||
				node.Rows+node.Removed+node.Rechecked > 1 || node.Loops > float64(rawLimit) || node.Searches != nil && *node.Searches > float64(rawLimit) {
				t.Fatalf("replacement absence must use a bounded exact native point probe: %+v", node)
			}
		}
		for _, child := range node.Plans {
			walk(child)
		}
	}
	walk(root)
	if !seen {
		t.Fatal("plan omitted the native replacement authority")
	}
}
