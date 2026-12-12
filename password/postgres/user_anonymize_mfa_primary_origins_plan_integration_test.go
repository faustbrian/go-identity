//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgtype"
)

// The caller installs the real native history and discovery index. This probe
// adds only rollback-only storage rows, not authenticated primaries or cascade
// authority; native business acceptance remains the caller's separate proof.
func probeUserAnonymizeMFAPrimaryOriginsPlans(t *testing.T, ctx context.Context, pool *database.Pool, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	if ctx == nil || pool == nil || pool.Raw() == nil {
		t.Fatal("MFA primary origin plan probe requires the borrowed native primary pool")
	}
	if _, finite := ctx.Deadline(); !finite {
		t.Fatal("MFA primary origin plan probe requires a finite context")
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin rollback-only MFA primary origin plan probe", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'"); err != nil {
		t.Fatal("bound the MFA primary origin storage probe", err)
	}
	var ready bool
	if err := tx.QueryRow(ctx, userAnonymizeMFAPrimaryOriginsIndexReadySQL).Scan(&ready); err != nil || !ready {
		t.Fatal("installed native MFA primary origin index is not physically ready", err)
	}
	if tag, err := tx.Exec(ctx, populateMFAPrimaryOriginsPlanSQL, string(scope.TenantID)); err != nil || tag.RowsAffected() != 2210 {
		t.Fatal("populate rollback-only native MFA primary storage groups", err)
	}
	if _, err := tx.Exec(ctx, "ANALYZE identity_password.mfa_primary_records"); err != nil {
		t.Fatal("analyze the populated native MFA primary storage table", err)
	}
	var engine, columns, indexes string
	var volume int64
	var indexBytes int64
	if err := tx.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
  FROM information_schema.columns WHERE table_schema='identity_password' AND table_name='mfa_primary_records'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='identity_password' AND tablename='mfa_primary_records'),
 (SELECT count(*) FROM identity_password.mfa_primary_records),
 pg_relation_size('identity_password.mfa_primary_records_user_anonymize_origins')`).Scan(&engine, &columns, &indexes, &volume, &indexBytes); err != nil || volume < 2210 || indexBytes <= 0 {
		t.Fatal("record populated native MFA primary query context", err)
	}
	t.Logf("engine=%s columns=%s indexes=%s native_rows=%d index_bytes=%d; rollback-only seed: dense=96 sparse=2 same-tenant sibling users=2048 other-tenant same-user=64; no planner overrides",
		engine, columns, indexes, volume, indexBytes)
	description, err := tx.Prepare(ctx, "", userAnonymizeMFAPrimaryOriginsSQL)
	if err != nil {
		t.Fatal("prepare exact native MFA primary page SQL", err)
	}
	if len(description.ParamOIDs) != 4 || description.ParamOIDs[2] != pgtype.ByteaOID {
		t.Fatalf("exact native MFA primary page SQL lost its bytea cursor binding; parameter OIDs=%v", description.ParamOIDs)
	}
	t.Logf("exact MFA primary origin page SQL=%s; Go bindings string,string,[]byte,int32; prepared parameter OIDs=%v",
		userAnonymizeMFAPrimaryOriginsSQL, description.ParamOIDs)
	key := func(n uint64) []byte {
		raw := make([]byte, 16)
		copy(raw, []byte{0xde, 0xca, 0xf0, 0x37})
		binary.BigEndian.PutUint64(raw[8:], n)
		return raw
	}
	for _, test := range []struct {
		name, tenant, user string
		cursor             []byte
		limit              int32
		rows               float64
	}{
		{"dense-first", string(scope.TenantID), "mfa-origin-plan-dense", []byte{}, 33, 33},
		{"dense-continuation", string(scope.TenantID), "mfa-origin-plan-dense", key(32), 33, 33},
		{"dense-tail", string(scope.TenantID), "mfa-origin-plan-dense", key(80), 33, 16},
		{"dense-exhausted", string(scope.TenantID), "mfa-origin-plan-dense", key(96), 33, 0},
		{"sparse-first", string(scope.TenantID), "mfa-origin-plan-sparse", []byte{}, 33, 2},
		{"sparse-continuation", string(scope.TenantID), "mfa-origin-plan-sparse", key(97), 2, 1},
		{"sparse-exhausted", string(scope.TenantID), "mfa-origin-plan-sparse", key(98), 2, 0},
		{"other-tenant", "mfa-origin-plan-other", "mfa-origin-plan-dense", []byte{}, 33, 33},
		{"absent-user", string(scope.TenantID), "mfa-origin-plan-absent", []byte{}, 33, 0},
		{"absent-tenant", "mfa-origin-plan-absent", "mfa-origin-plan-dense", []byte{}, 33, 0},
	} {
		args := []any{test.tenant, test.user, test.cursor, test.limit}
		// Execute the actual bounded int32 argument through this connection's
		// native pgx type map. LIMIT may infer int8, and a fresh standalone map
		// need not know installed directory domains; neither changes the caller.
		for sample := range 4 {
			started := time.Now()
			var wire []byte
			if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizeMFAPrimaryOriginsSQL, args...).Scan(&wire); err != nil {
				t.Fatal("measure exact native MFA primary origin page", test.name, err)
			}
			elapsed := time.Since(started)
			var plans []struct {
				Plan          signinRecordOriginPagePlan
				ExecutionTime float64 `json:"Execution Time"`
				PlanningTime  float64 `json:"Planning Time"`
			}
			err := json.Unmarshal(wire, &plans)
			clear(wire)
			if err != nil || len(plans) != 1 {
				t.Fatal("decode native MFA primary origin page plan", test.name, err)
			}
			root := plans[0].Plan
			if root.Node != "Limit" || root.Rows != test.rows || root.Loops != 1 || root.Removed != 0 || root.Rechecked != 0 || len(root.Plans) != 1 {
				t.Fatalf("MFA primary origin %s did not return its bounded fixture page: %+v", test.name, root)
			}
			seek := root.Plans[0]
			if (seek.Node != "Index Scan" && seek.Node != "Index Only Scan") || seek.Direction != "Forward" ||
				seek.Relation != "mfa_primary_records" || seek.Index != "mfa_primary_records_user_anonymize_origins" ||
				!strings.Contains(seek.Condition, "tenant_id") || !strings.Contains(seek.Condition, "user_id") || !strings.Contains(seek.Condition, "command_id >") ||
				seek.Rows != test.rows || seek.Rows > float64(test.limit) || seek.Loops != 1 || seek.Removed != 0 || seek.Rechecked != 0 || len(seek.Plans) != 0 {
				t.Fatalf("MFA primary origin %s did not use an exact ordered retained-index seek without sort or post-limit filtering: %+v", test.name, seek)
			}
			if sample != 0 {
				t.Logf("mfa_primary_origin_page=%s sample=%d returned=%g visible_candidates=%g loops=%g filtered=%g rechecked=%g heap_fetches=%g; scan=%s direction=%s; shared hit=%d read=%d; server=%gms planning=%gms client=%s",
					test.name, sample, root.Rows, seek.Rows+seek.Removed+seek.Rechecked, seek.Loops, seek.Removed, seek.Rechecked,
					seek.HeapFetches, seek.Node, seek.Direction, root.SharedHits, root.SharedReads, plans[0].ExecutionTime, plans[0].PlanningTime, elapsed)
			}
		}
	}
	for sample := range 3 {
		started := time.Now()
		var wire []byte
		if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizeMFAPrimaryOriginsIndexReadySQL).Scan(&wire); err != nil {
			t.Fatal("measure exact native MFA primary index readiness metadata", err)
		}
		elapsed := time.Since(started)
		var plans []struct {
			Plan          signinRecordOriginPagePlan
			ExecutionTime float64 `json:"Execution Time"`
		}
		err := json.Unmarshal(wire, &plans)
		clear(wire)
		if err != nil || len(plans) != 1 || plans[0].Plan.Rows != 1 || plans[0].Plan.Loops != 1 {
			t.Fatal("native MFA primary index readiness metadata did not yield one Boolean result", err)
		}
		t.Logf("mfa_primary_origin_index_readiness sample=%d parameters=none returned=%g shared hit=%d read=%d server=%gms client=%s",
			sample+1, plans[0].Plan.Rows, plans[0].Plan.SharedHits, plans[0].Plan.SharedReads, plans[0].ExecutionTime, elapsed)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("release all synthetic MFA primary origin storage rows", err)
	}
	t.Log("New query incremental read cost with native binding types, one discarded warmup and three warm samples per page, and three exact readiness samples. Fixtures preserve native storage constraints but do not establish original proof, committed challenge, admission, erasure or acknowledgement authority. Visible candidate counts exclude invisible MVCC entries; measurements exclude setup, index build, pool acquisition, admission, contention, commit and production-scale throughput. All inserted storage rows are rolled back.")
}

const populateMFAPrimaryOriginsPlanSQL = `WITH corpus AS (
 SELECT n,
 CASE WHEN n>2146 THEN 'mfa-origin-plan-other' ELSE $1 END AS tenant_id,
 CASE WHEN n<=96 OR n>2146 THEN 'mfa-origin-plan-dense'
      WHEN n<=98 THEN 'mfa-origin-plan-sparse'
      ELSE 'mfa-origin-plan-sibling-'||n END AS user_id,
 decode('decaf037'||lpad(to_hex(n),24,'0'),'hex') AS original
 FROM generate_series(1,2210) n
), users AS (
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT DISTINCT tenant_id,user_id,'active',1 FROM corpus
), claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT original,tenant_id,'identity.password.signin',decode(repeat('08',32),'hex'),1,decode('09','hex') FROM corpus
 RETURNING command_id,tenant_id,purpose
), journals AS (
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM claims
)
INSERT INTO identity_password.mfa_primary_records(proof_id,tenant_id,user_id,command_id,purpose,record_digest,record)
SELECT translate(rtrim(encode(original,'base64'),'='),'+/','-_'),tenant_id,user_id,original,'identity.password.signin',
 decode(repeat('09',32),'hex'),decode('09','hex') FROM corpus`
