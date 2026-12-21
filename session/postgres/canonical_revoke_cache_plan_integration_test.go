//go:build integration

package postgres

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type canonicalCacheQueryPlanNode struct {
	NodeType   string                        `json:"Node Type"`
	ActualRows float64                       `json:"Actual Rows"`
	Plans      []canonicalCacheQueryPlanNode `json:"Plans"`
}

func canonicalCachePointPlan(t *testing.T, node canonicalCacheQueryPlanNode) {
	t.Helper()
	if strings.Contains(node.NodeType, "Seq Scan") || node.ActualRows > 1 {
		t.Fatalf("unbounded checkpoint access: %s returned %.0f rows", node.NodeType, node.ActualRows)
	}
	for _, child := range node.Plans {
		canonicalCachePointPlan(t, child)
	}
}

func testCanonicalSessionCacheQueryBounds(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	// This is an original-shaped scale corpus, not an authority fixture. LIKE
	// preserves native domains, checks and indexes; no domain owner is bypassed
	// by the actual behavior tests. A terminal row is unique per tenant/session.
	if _, err := pool.Raw().Exec(ctx, `CREATE SCHEMA cache_plan;
CREATE TABLE cache_plan.session_revocations(LIKE session_store.session_revocations INCLUDING ALL);
CREATE TRIGGER canonical_cache_guard BEFORE UPDATE OR DELETE ON cache_plan.session_revocations FOR EACH ROW EXECUTE FUNCTION session_store.keep_canonical_session_cache_checkpoint();
INSERT INTO cache_plan.session_revocations(tenant_id,command_id,purpose,user_id,session_id,before_version,after_version,binding_digest,record_digest,canonical_event_id,canonical_event_digest,cache_projection_digest)
 SELECT CASE WHEN n<=9000 THEN 'dense-tenant' ELSE 'sparse-tenant' END,
 decode(lpad(to_hex(n),32,'0'),'hex'),'identity.session.revoke-one','plan-user','plan-'||n,7,8,
 decode(repeat('12',32),'hex'),decode(repeat('13',32),'hex'),
 CASE WHEN n%3=0 THEN NULL ELSE decode(repeat('14',16),'hex') END,
 CASE WHEN n%3=0 THEN NULL ELSE decode(repeat('15',32),'hex') END,
 CASE WHEN n%3=2 THEN decode(repeat('41',32),'hex') ELSE NULL END
 FROM generate_series(1,10000) AS n;
ANALYZE cache_plan.session_revocations`); err != nil {
		t.Fatal(err)
	}
	var server string
	var rows int64
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),count(*) FROM cache_plan.session_revocations`).Scan(&server, &rows); err != nil || rows != 10000 {
		t.Fatal("representative scale corpus", rows, err)
	}
	t.Logf("PostgreSQL %s; 10000 original-shaped rows; dense tenant 9000/sparse tenant 1000; native tenant+command PK and tenant+session unique index", server)
	command := func(n uint64) []byte { id := make([]byte, 16); binary.BigEndian.PutUint64(id[8:], n); return id }
	filled := func(value byte, size int) []byte {
		b := make([]byte, size)
		for i := range b {
			b[i] = value
		}
		return b
	}
	schema := pgx.Identifier{"cache_plan"}.Sanitize()
	type queryCase struct {
		name, sql, tenant string
		id                uint64
		args              func(string, uint64) []any
	}
	readArgs := func(tenant string, id uint64) []any { return []any{tenant, command(id)} }
	effectArgs := func(tenant string, id uint64) []any {
		return []any{tenant, command(id), filled(0x14, 16), filled(0x15, 32), filled(0x41, 32)}
	}
	captureArgs := func(tenant string, id uint64) []any {
		return []any{tenant, command(id), filled(0x14, 16), filled(0x15, 32), "identity.session.revoke-one", fmt.Sprintf("plan-%d", id), "7", "8", filled(0x12, 32)}
	}
	queries := []queryCase{
		{"read-dense", canonicalSessionCacheReadSQL(schema), "dense-tenant", 6000, readArgs},
		{"read-sparse", canonicalSessionCacheReadSQL(schema), "sparse-tenant", 9999, readArgs},
		{"read-no-match", canonicalSessionCacheReadSQL(schema), "dense-tenant", 10001, readArgs},
		{"read-foreign-tenant", canonicalSessionCacheReadSQL(schema), "foreign-tenant", 6000, readArgs},
		{"capture-dense", canonicalSessionCacheCaptureSQL(schema), "dense-tenant", 6000, captureArgs},
		{"capture-sparse", canonicalSessionCacheCaptureSQL(schema), "sparse-tenant", 9999, captureArgs},
		{"bind-dense", canonicalSessionCacheBindSQL(schema), "dense-tenant", 6001, effectArgs},
		{"bind-sparse", canonicalSessionCacheBindSQL(schema), "sparse-tenant", 10000, effectArgs},
		{"confirm-dense", canonicalSessionCacheConfirmSQL(schema), "dense-tenant", 6002, effectArgs},
		{"confirm-sparse", canonicalSessionCacheConfirmSQL(schema), "sparse-tenant", 9998, effectArgs},
		{"capture-no-match", canonicalSessionCacheCaptureSQL(schema), "dense-tenant", 10001, captureArgs},
		{"bind-no-match", canonicalSessionCacheBindSQL(schema), "dense-tenant", 10001, effectArgs},
		{"confirm-no-match", canonicalSessionCacheConfirmSQL(schema), "dense-tenant", 10001, effectArgs},
	}
	for _, query := range queries {
		t.Run(query.name, func(t *testing.T) {
			args := query.args(query.tenant, query.id)
			types := make([]string, len(args))
			for i, arg := range args {
				types[i] = fmt.Sprintf("%T", arg)
			}
			t.Logf("executed SQL: %s; binding types: %s", query.sql, strings.Join(types, ","))
			var measurements []float64
			for range 5 {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var wire []byte
				err = tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, args...).Scan(&wire)
				if err != nil {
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
					t.Fatal("native query plan", err)
				}
				canonicalCachePointPlan(t, plans[0].Plan)
				measurements = append(measurements, plans[0].ExecutionTime)
			}
			t.Logf("server execution milliseconds, warm local corpus, five executions: %v", measurements)
		})
	}
}
