//go:build integration

package postgres

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"

	database "github.com/faustbrian/go-postgres"
)

func testCanonicalFamilyQueryBounds(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	// This native-shaped scale corpus is query evidence, not a family authority
	// fixture. LIKE preserves the actual domains, checks and usable primary key.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA family_cache_plan;
CREATE TABLE family_cache_plan.family_revocations(LIKE session_store.family_revocations INCLUDING ALL);
CREATE TRIGGER family_cache_guard BEFORE UPDATE OR DELETE ON family_cache_plan.family_revocations FOR EACH ROW EXECUTE FUNCTION session_store.keep_canonical_family_cache_checkpoint();
INSERT INTO family_cache_plan.family_revocations(tenant_id,command_id,purpose,user_id,family_id,before_version,after_version,binding_digest,canonical_event_id,canonical_event_digest,cache_projection_digest)
 SELECT CASE WHEN n<=9000 THEN 'dense-tenant' ELSE 'sparse-tenant' END,
 decode(lpad(to_hex(n),32,'0'),'hex'),'identity.session.revoke-family','plan-user','plan-'||n,7,8,
 decode(repeat('12',32),'hex'),
 CASE WHEN n%3=0 THEN NULL ELSE decode(repeat('14',16),'hex') END,
 CASE WHEN n%3=0 THEN NULL ELSE decode(repeat('15',32),'hex') END,
 CASE WHEN n%3=2 THEN decode(repeat('41',32),'hex') ELSE NULL END
 FROM generate_series(1,10000) AS n;
ANALYZE family_cache_plan.family_revocations`); err != nil {
		t.Fatal(err)
	}
	var server string
	var count int64
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),count(*) FROM family_cache_plan.family_revocations`).Scan(&server, &count); err != nil || count != 10000 {
		t.Fatal("family scale corpus", err)
	}
	t.Logf("PostgreSQL %s; 10000 original-shaped family rows; dense tenant9000/sparse1000; native tenant+command primary key", server)
	command := func(n uint64) []byte { id := make([]byte, 16); binary.BigEndian.PutUint64(id[8:], n); return id }
	filled := func(v byte, n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = v
		}
		return b
	}
	type queryCase struct {
		name, sql, tenant string
		id                uint64
		args              func(string, uint64) []any
	}
	read := func(tenant string, id uint64) []any { return []any{tenant, command(id)} }
	effect := func(tenant string, id uint64) []any {
		return []any{tenant, command(id), filled(0x14, 16), filled(0x15, 32), filled(0x41, 32)}
	}
	capture := func(tenant string, id uint64) []any {
		return []any{tenant, command(id), filled(0x14, 16), filled(0x15, 32), "identity.session.revoke-family", fmt.Sprintf("plan-%d", id), "7", "8", filled(0x12, 32)}
	}
	schema := `"family_cache_plan"`
	cases := []queryCase{
		{"read-dense", canonicalFamilyCacheReadSQL(schema), "dense-tenant", 6000, read},
		{"read-sparse", canonicalFamilyCacheReadSQL(schema), "sparse-tenant", 9999, read},
		{"read-absent", canonicalFamilyCacheReadSQL(schema), "dense-tenant", 10001, read},
		{"read-foreign", canonicalFamilyCacheReadSQL(schema), "foreign-tenant", 6000, read},
		{"capture-dense", canonicalFamilyCacheCaptureSQL(schema), "dense-tenant", 6000, capture},
		{"capture-sparse", canonicalFamilyCacheCaptureSQL(schema), "sparse-tenant", 9999, capture},
		{"capture-absent", canonicalFamilyCacheCaptureSQL(schema), "dense-tenant", 10001, capture},
		{"bind-dense", canonicalFamilyCacheBindSQL(schema), "dense-tenant", 6001, effect},
		{"bind-sparse", canonicalFamilyCacheBindSQL(schema), "sparse-tenant", 10000, effect},
		{"bind-absent", canonicalFamilyCacheBindSQL(schema), "dense-tenant", 10001, effect},
		{"confirm-dense", canonicalFamilyCacheConfirmSQL(schema), "dense-tenant", 6002, effect},
		{"confirm-sparse", canonicalFamilyCacheConfirmSQL(schema), "sparse-tenant", 9998, effect},
		{"confirm-absent", canonicalFamilyCacheConfirmSQL(schema), "dense-tenant", 10001, effect},
	}
	for _, query := range cases {
		t.Run(query.name, func(t *testing.T) {
			args := query.args(query.tenant, query.id)
			measurements := make([]float64, 0, 5)
			for range 5 {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var wire []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, args...).Scan(&wire); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				var plans []struct {
					Plan          canonicalCacheQueryPlanNode `json:"Plan"`
					ExecutionTime float64                     `json:"Execution Time"`
				}
				if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("family native query plan", err)
				}
				canonicalCachePointPlan(t, plans[0].Plan)
				measurements = append(measurements, plans[0].ExecutionTime)
			}
			t.Logf("server execution milliseconds, warm local corpus, five executions: %v", measurements)
		})
	}
}
