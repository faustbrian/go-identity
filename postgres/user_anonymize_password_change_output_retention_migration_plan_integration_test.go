//go:build integration

package postgres

import (
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizePasswordChangeOutputRetentionNativeLookupPlans(t *testing.T) {
	f := passwordChangeOutputRetentionDatabase(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=3960 THEN 'retention-dense' ELSE 'retention-sparse' END,'plan-user-'||n::text,'active',1
 FROM generate_series(1,4000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode('01'||lpad(to_hex(n),30,'0'),'hex'),CASE WHEN n<=3960 THEN 'retention-dense' ELSE 'retention-sparse' END,
 'identity.password.change',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM generate_series(1,4000) n;
INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT 'output-retention',tenant_id,'plan-user-'||n::text,'user','POST',purpose,
 decode(lpad(encode(command_id,'hex'),64,'0'),'hex'),command_id,decode(repeat('01',32),'hex'),1,decode('a0','hex'),$1,decode(repeat('09',64),'hex')
 FROM identity.identity_command_id_claims c JOIN generate_series(1,4000) n ON c.command_id=decode('01'||lpad(to_hex(n),30,'0'),'hex');
UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending'
 WHERE tenant_id='retention-dense' AND user_id='plan-user-3960';
UPDATE identity.users SET legal_hold=true,legal_hold_version=2,privacy_epoch=2
 WHERE tenant_id='retention-dense' AND user_id='plan-user-2';
ANALYZE identity.users; ANALYZE identity.identity_command_id_claims; ANALYZE identity.request_key_mappings;`, pgx.QueryExecModeSimpleProtocol, passwordChangeInputPreparationIdentity[:]); err != nil {
		t.Fatal("populate synthetic native keyed lookup cardinality", err)
	}
	var engine, columns, indexes string
	var mappings, claims, users int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('users','identity_command_id_claims','request_key_mappings')),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename IN ('users','identity_command_id_claims','request_key_mappings')),
 (SELECT count(*) FROM identity.request_key_mappings),(SELECT count(*) FROM identity.identity_command_id_claims),(SELECT count(*) FROM identity.users)`).Scan(&engine, &columns, &indexes, &mappings, &claims, &users); err != nil || mappings != 4000 || claims != 4000 || users != 4004 {
		t.Fatal("native point-lookup corpus changed", mappings, claims, users, err)
	}
	// This is the exact trigger SELECT, with only the two typed NEW record
	// fields bound through the driver for direct plans and repeated timing.
	query := strings.NewReplacer("NEW.command_id", "$1", "NEW.tenant_id", "$2").Replace(passwordChangeOutputRetentionRootSQL)
	t.Logf("engine=%s columns=%s indexes=%s mappings=%d claims=%d users=%d dense=3960 sparse=40", engine, columns, indexes, mappings, claims, users)
	t.Log("New query, no predecessor. Incremental trigger work is one exact mapping, claim and user point lookup; current native writer already owns the claim and user lock. One discarded warmup and three warm samples; no cold-cache, end-to-end cryptographic, commit/durability, throughput or production-scale claim.")
	for _, variant := range []struct {
		name, tenant string
		ordinal      uint64
		found        bool
	}{
		{"dense-active", "retention-dense", 1, true},
		{"sparse-active", "retention-sparse", 3999, true},
		{"active-preservation-hold", "retention-dense", 2, true},
		{"missing-command", "retention-dense", 4001, false},
		{"foreign-tenant", "retention-sparse", 1, false},
		{"suspended-subject", "retention-dense", 3960, false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			key := make([]byte, 16)
			key[0] = 1
			binary.BigEndian.PutUint64(key[8:], variant.ordinal)
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, []any{key, variant.tenant})
			if err != nil || len(oids) != 2 || oids[0] != pgtype.ByteaOID || oids[1] != pgtype.TextOID {
				t.Fatal("native trigger record bindings changed", oids, err)
			}
			for sample := range 4 {
				tx := f.begin(t)
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, values, oids, formats, nil))
				wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
				var plans []scimStandaloneMappingPlan
				if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
					t.Fatal("decode native retention barrier lookup plan", err)
				}
				assertPasswordChangeOutputRetentionPlan(t, plans[0].Plan)
				started := time.Now()
				rows = pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(f.ctx, query, values, oids, formats, nil))
				selected, err := pgx.CollectRows(rows, pgx.RowTo[int])
				elapsed := time.Since(started)
				want := 0
				if variant.found {
					want = 1
				}
				if err != nil || len(selected) != want || want == 1 && selected[0] != 1 {
					t.Fatal("exact native subject lookup changed", len(selected), err)
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				if sample > 0 {
					t.Logf("warm_sample=%d exact_SQL=%s Go_bindings=[]byte,string OIDs=%v formats=%v matched=%d server_ms=%g client_read=%s root_shared_hit=%g root_shared_read=%g", sample, query, oids, formats, want, plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads)
				}
			}
		})
	}
}

func assertPasswordChangeOutputRetentionPlan(t *testing.T, root scimStandaloneMappingPlanNode) {
	t.Helper()
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(node scimStandaloneMappingPlanNode) {
		if node.Relation != "" {
			indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
			keyed := strings.Contains(node.IndexCond, "command_id")
			switch node.Relation {
			case "request_key_mappings", "identity_command_id_claims":
			case "users":
				keyed = strings.Contains(node.IndexCond, "tenant_id") && strings.Contains(node.IndexCond, "user_id")
			default:
				t.Fatal("retention barrier queried an unrelated relation", node.Relation)
			}
			if !indexed || !keyed || node.ActualLoops > 1 || (node.ActualRows+node.Removed)*node.ActualLoops > 1 {
				t.Errorf("retention barrier escaped an exact point key: relation=%s node=%s index=%s rows=%g removed=%g loops=%g", node.Relation, node.NodeType, node.IndexName, node.ActualRows, node.Removed, node.ActualLoops)
			}
		}
		for _, child := range node.Plans {
			inspect(child)
		}
	}
	inspect(root)
	// Three indexed points plus tuple lock bookkeeping must not become a
	// history scan; this is a generous work bound, not a latency promise.
	if root.SharedHits+root.SharedReads > 128 {
		t.Error("retention point lookup exceeded 128 root shared-buffer accesses")
	}
}
