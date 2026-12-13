//go:build integration

package postgres

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestTOTPAbortedEnrollmentOutputDiscoveryQueriesAtScale(t *testing.T) {
	f := newTOTPAbortedEnrollmentDiscoveryFixture(t, 19, 16, nil)
	if _, err := f.pool.Raw().Exec(f.ctx, totpAbortedDiscoveryScaleSQL, pgx.QueryExecModeSimpleProtocol,
		string(f.scope.TenantID), string(f.scope.UserID), f.coordinator.requestKeys.Namespace); err != nil {
		t.Fatal("populate skewed immutable mapping and primary-key join corpus", err)
	}
	var engine, columns, indexes string
	var mappings, dense, namespaces, commands int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),', '
 ORDER BY table_schema,table_name,ordinal_position) FROM information_schema.columns
 WHERE (table_schema,table_name) IN (('identity','request_key_mappings'),('identity','request_key_namespaces'),('identity','identity_command_id_claims'),('identity','commands'),('identity_mfa','totp_factors'))),
 (SELECT string_agg(indexdef,'; ' ORDER BY schemaname,indexname) FROM pg_indexes
 WHERE (schemaname,tablename) IN (('identity','request_key_mappings'),('identity','request_key_namespaces'),('identity','identity_command_id_claims'),('identity','commands'),('identity_mfa','totp_factors'))),
 (SELECT count(*) FROM identity.request_key_mappings),
 (SELECT count(*) FROM identity.request_key_mappings WHERE namespace=$1 AND tenant_id=$2 AND actor_id=$3),
 (SELECT count(*) FROM identity.request_key_namespaces),(SELECT count(*) FROM identity.commands)`,
		f.coordinator.requestKeys.Namespace, string(f.scope.TenantID), string(f.scope.UserID)).Scan(&engine, &columns, &indexes, &mappings, &dense, &namespaces, &commands); err != nil || mappings != 12020 || dense != 6019 || namespaces != 2002 || commands != 12005 {
		t.Fatal("query corpus differs from declared scale", mappings, dense, namespaces, commands, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s mappings=%d dense_subject_mappings=%d namespaces=%d commands=%d; new bounded list without predecessor. Isolated warm corpus, not production volume, cold cache, concurrent load or native cryptographic throughput.", engine, columns, indexes, mappings, dense, namespaces, commands)
	var middle, tail, end []byte
	for index, dest := range []*[]byte{&middle, &tail, &end} {
		n := []int{3000, 5999, 6000}[index]
		key := totpAbortedDiscoveryScaleKey(n)
		if err := f.pool.Raw().QueryRow(f.ctx, resolveTOTPAbortedEnrollmentOutputCursorSQL, key, f.coordinator.requestKeys.Namespace, string(f.scope.TenantID), string(f.scope.UserID)).Scan(dest); err != nil {
			t.Fatal("resolve internal bounded corpus position", err)
		}
		defer clear(*dest)
	}
	for _, target := range []struct {
		name, tenant, actor string
		cursor              []byte
		rows                int
	}{
		{"dense-first-sparse-matches", string(f.scope.TenantID), string(f.scope.UserID), []byte{}, 17},
		{"dense-middle-nonmatches", string(f.scope.TenantID), string(f.scope.UserID), middle, 17},
		{"dense-tail", string(f.scope.TenantID), string(f.scope.UserID), tail, 1},
		{"empty-tail", string(f.scope.TenantID), string(f.scope.UserID), end, 0},
		{"hot-sparse", string(f.scope.TenantID), "other-6001", []byte{}, 1},
		{"cold-dense", "totp-discovery-cold", "cold-actor", []byte{}, 17},
		{"absent-actor", string(f.scope.TenantID), "absent", []byte{}, 0},
		{"foreign-tenant", "absent", string(f.scope.UserID), []byte{}, 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			for sample := range 4 {
				tx := f.begin(t)
				totpAbortedDiscoveryQueryPlan(t, f, tx, target.name, listTOTPAbortedEnrollmentOutputCandidatesSQL,
					[]any{f.coordinator.requestKeys.Namespace, target.tenant, target.actor, target.cursor, int32(17)}, target.rows, 17, sample)
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	for _, target := range []struct {
		name, tenant string
		key          []byte
		rows         int
	}{
		{"cursor-hit", string(f.scope.TenantID), totpAbortedDiscoveryScaleKey(3000), 1},
		{"cursor-miss", string(f.scope.TenantID), totpAbortedDiscoveryScaleKey(13000), 0},
		{"cursor-foreign", "absent", totpAbortedDiscoveryScaleKey(3000), 0},
	} {
		for sample := range 4 {
			tx := f.begin(t)
			totpAbortedDiscoveryQueryPlan(t, f, tx, target.name, resolveTOTPAbortedEnrollmentOutputCursorSQL,
				[]any{target.key, f.coordinator.requestKeys.Namespace, target.tenant, string(f.scope.UserID)}, target.rows, 1, sample)
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	for sample := range 4 {
		tx := f.begin(t)
		started := time.Now()
		first, err := f.list(tx, "", 16)
		if err != nil || len(first.Originals) != 0 || !first.More || first.NextAfter != f.originals[15] {
			t.Fatal("populated list skipped its mapping-first bound", err)
		}
		second, err := f.list(tx, first.NextAfter, 16)
		if err != nil || len(second.Originals) != 3 || !second.More {
			t.Fatal("populated list lost authenticated sparse candidates", err)
		}
		if sample != 0 {
			t.Logf("full two-page list sample=%d client=%s; admission, readiness, scoped cursor, at most17 point-joined mappings per page and three local owner authentications included; connection acquisition and transaction completion excluded", sample, time.Since(started))
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func totpAbortedDiscoveryQueryPlan(t *testing.T, f *totpAbortedDiscoveryFixture, tx pgx.Tx, name, sql string, args []any, expected, bound, sample int) {
	t.Helper()
	codecs := pgtype.NewMap()
	values, oids, formats, err := encodeWorkParameters(codecs, args)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil))
	wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
	defer clear(wire)
	elapsed := time.Since(started)
	var plans []scimStandaloneMappingPlan
	if err != nil || json.Unmarshal(wire, &plans) != nil || len(plans) != 1 || plans[0].Plan.ActualRows != float64(expected) {
		t.Fatal("bounded discovery plan returned an unexpected result", err)
	}
	var inspect func(scimStandaloneMappingPlanNode)
	inspect = func(n scimStandaloneMappingPlanNode) {
		if n.Relation != "" && n.ActualLoops > 0 {
			work := (n.ActualRows + n.Removed) * n.ActualLoops
			if !strings.Contains(n.NodeType, "Index") || n.IndexName == "" || work > float64(bound) {
				t.Errorf("unbounded native relation access: relation=%s access=%s index=%s rows=%g removed=%g loops=%g bound=%d", n.Relation, n.NodeType, n.IndexName, n.ActualRows, n.Removed, n.ActualLoops, bound)
			}
			if n.Relation == "request_key_mappings" && sql == listTOTPAbortedEnrollmentOutputCandidatesSQL {
				if n.IndexName != "request_key_mappings_pkey" || !strings.Contains(n.IndexCond, "key_digest") || !strings.Contains(n.IndexCond, "namespace") || !strings.Contains(n.IndexCond, "actor_id") || !strings.Contains(n.IndexCond, "tenant_id") {
					t.Error("mapping prefix escaped the existing complete primary key")
				}
			} else if n.Relation != "request_key_mappings" && n.Relation != "request_key_namespaces" && (!strings.Contains(n.IndexCond, "command_id") || n.ActualRows+n.Removed > 1) {
				t.Error("native candidate join escaped its original command point key")
			}
			if sample != 0 {
				// Index conditions contain request-key digests. Report measured
				// work and access paths, never the condition or raw plan bytes.
				t.Logf("case=%s sample=%d relation=%s access=%s index=%s rows_per_loop=%g removed_per_loop=%g loops=%g shared_hits=%g shared_reads=%g", name, sample, n.Relation, n.NodeType, n.IndexName, n.ActualRows, n.Removed, n.ActualLoops, n.SharedHits, n.SharedReads)
			}
		}
		for _, child := range n.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	if sample != 0 {
		t.Logf("case=%s sample=%d SQL=%s typed_OIDs=%v formats=%v server_ms=%g client_explain=%s; values and digest-bearing conditions withheld; one prior warmup discarded", name, sample, sql, oids, formats, plans[0].ExecutionTime, elapsed)
	}
}

func totpAbortedDiscoveryScaleKey(n int) []byte {
	key, _ := hex.DecodeString(fmt.Sprintf("5c%030x", n))
	return key
}

const totpAbortedDiscoveryScaleSQL = `
CREATE TEMP TABLE totp_discovery_scale AS SELECT n,
 decode('5c'||lpad(to_hex(n),30,'0'),'hex') command_id,
 CASE WHEN n<=10000 THEN $1 ELSE 'totp-discovery-cold' END tenant_id,
 CASE WHEN n<=6000 THEN $2 WHEN n<=10000 THEN 'other-'||n ELSE 'cold-actor' END actor_id,
 decode('11'||lpad(to_hex(n),62,'0'),'hex') key_digest FROM generate_series(1,12000) n;
INSERT INTO identity.request_key_namespaces(namespace,key_identity)
 SELECT 'totp-discovery-namespace-'||n,decode(repeat('01',32),'hex') FROM generate_series(1,2000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,'identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('a0','hex') FROM totp_discovery_scale;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 SELECT command_id,tenant_id,'identity.mfa.enable','committed',3,3,command_id,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now(),
 decode('a0','hex'),4,2,2,decode(repeat('5a',64),'hex'),decode('a0','hex') FROM totp_discovery_scale;
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,encrypted_secret,created_purpose,created_command_id)
 SELECT tenant_id,actor_id,translate(rtrim(encode(command_id,'base64'),'='),'+/','-_'),1,decode(repeat('19',64),'hex'),'identity.mfa.enable',command_id FROM totp_discovery_scale;
INSERT INTO identity.request_key_mappings(namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,request_preparation_ciphertext)
 SELECT $3,tenant_id,actor_id,'user','POST','identity.mfa.enable',key_digest,command_id,decode(repeat('01',32),'hex'),1,decode('a0','hex'),
 decode(repeat('02',32),'hex'),decode(repeat('03',64),'hex') FROM totp_discovery_scale;
ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands; ANALYZE identity.request_key_mappings;
ANALYZE identity.request_key_namespaces; ANALYZE identity_mfa.totp_factors;`
