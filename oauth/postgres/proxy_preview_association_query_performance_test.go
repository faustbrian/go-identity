//go:build integration && queryperformance

package postgres

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Synthetic opaque rows measure the actual point queries, not authentication,
// provider interoperability, production scale or cold-cache contention.
func TestProxyPreviewAssociationQueriesRemainPointBounded(t *testing.T) {
	ctx, db := rpMigrationDatabase(t)
	const schema = "proxy_association_perf"
	if _, err := db.Exec(ctx, `CREATE SCHEMA proxy_association_perf`); err != nil {
		t.Fatal(err)
	}
	bindings, err := (ProxyPreviewBindingMigrationSource{Schema: schema, Version: 100}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	associations, err := (ProxyPreviewAssociationMigrationSource{Schema: schema, Version: 101}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range append(bindings, associations...) {
		if _, err := db.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(ctx, `INSERT INTO proxy_association_perf.proxy_preview_bindings
 (tenant_id,flow_id,origin_command_id,callback_command_id,issued_at,expires_at,binding_ciphertext,proof_ciphertext,version,settled_at)
 SELECT CASE WHEN i<=24000 THEN 'dense' ELSE 'sparse-'||((i-24001)/100)::text END,
 'flow-'||i::text,substring(sha256(convert_to('origin-'||i::text,'UTF8')) FROM 1 FOR 16),
 substring(sha256(convert_to('callback-'||i::text,'UTF8')) FROM 1 FOR 16),
 date_trunc('second',now())-interval '1 minute',date_trunc('second',now())+interval '3 minutes',decode('01','hex'),NULL,2,now()
 FROM generate_series(1,30000) i;
 INSERT INTO proxy_association_perf.proxy_preview_account_associations
 SELECT tenant_id,flow_id,origin_command_id,callback_command_id,'user-a','account-a',1,1,1
 FROM proxy_association_perf.proxy_preview_bindings WHERE flow_id NOT IN('flow-123','flow-24001');
 ANALYZE proxy_association_perf.proxy_preview_bindings;
 ANALYZE proxy_association_perf.proxy_preview_account_associations;`); err != nil {
		t.Fatal(err)
	}
	var engine string
	var total, dense, sparse int64
	if err := db.QueryRow(ctx, `SELECT version(),count(*),count(*) FILTER(WHERE tenant_id='dense'),count(*) FILTER(WHERE tenant_id='sparse-0') FROM proxy_association_perf.proxy_preview_bindings`).Scan(&engine, &total, &dense, &sparse); err != nil || total != 30000 || dense != 24000 || sparse != 100 {
		t.Fatal("representative point-query distribution differs", err)
	}
	t.Logf("engine=%s rows=%d dense=%d sparse_tenant=%d; 60 sparse tenants; warm sequential isolated samples; no predecessor query", engine, total, dense, sparse)
	metadata, err := db.Query(ctx, `SELECT table_name||'.'||column_name||'='||udt_schema||'.'||udt_name FROM information_schema.columns WHERE table_schema='proxy_association_perf'
 UNION ALL SELECT indexdef FROM pg_indexes WHERE schemaname='proxy_association_perf'`)
	if err != nil {
		t.Fatal(err)
	}
	for metadata.Next() {
		var definition string
		if err := metadata.Scan(&definition); err != nil {
			metadata.Close()
			t.Fatal(err)
		}
		t.Log(definition)
	}
	if err := metadata.Err(); err != nil {
		metadata.Close()
		t.Fatal(err)
	}
	metadata.Close()
	for _, selection := range []struct{ tenant, flow string }{{"dense", "flow-123"}, {"sparse-0", "flow-24001"}} {
		var origin, callback []byte
		if err := db.QueryRow(ctx, `SELECT origin_command_id,callback_command_id FROM proxy_association_perf.proxy_preview_bindings WHERE tenant_id=$1 AND flow_id=$2`, selection.tenant, selection.flow).Scan(&origin, &callback); err != nil {
			t.Fatal(err)
		}
		a := proxyPreviewAssociation{tenant: identity.TenantID(selection.tenant), flow: identity.PreAuthTransactionID(selection.flow), origin: identity.CommandID(base64.RawURLEncoding.EncodeToString(origin)), callback: identity.CommandID(base64.RawURLEncoding.EncodeToString(callback)), user: "user-a", account: "account-a", accountVersion: 1, linkVersion: 1, generation: 1}
		args := a.bindings()
		missingSource := append([]any(nil), args...)
		missingSource[1] = "flow-missing"
		t.Logf("driver_bindings=%T,%T,%T,%T,%T,%T,%T,%T,%T", args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7], args[8])
		for sample := range 3 {
			tx, err := db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
			for _, query := range []struct {
				name, sql string
				args      []any
				rows      int64
			}{
				{"missing_check", proxyPreviewAssociationCheckSQL(schema), args, 0},
				{"insert_missing_source", proxyPreviewAssociationInsertSQL(schema), missingSource, 0},
				{"insert", proxyPreviewAssociationInsertSQL(schema), args, 0},
				{"exact_check", proxyPreviewAssociationCheckSQL(schema), args, 1},
				{"foreign_account_check", proxyPreviewAssociationCheckSQL(schema), append(append([]any(nil), args[:5]...), "account-other", args[6], args[7], args[8]), 0},
			} {
				started := time.Now()
				var wire []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, query.args...).Scan(&wire); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(query.name, err)
				}
				var plan []struct {
					Plan          map[string]any
					ExecutionTime float64 `json:"Execution Time"`
				}
				if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 {
					_ = tx.Rollback(ctx)
					t.Fatal("decode actual point-query plan", err)
				}
				var inspect func(map[string]any)
				inspect = func(node map[string]any) {
					if relation, ok := node["Relation Name"].(string); ok && strings.HasPrefix(relation, "proxy_preview_") {
						if node["Node Type"] == "Seq Scan" {
							t.Error("point query scanned the custody table", query.name)
						}
						if rows, ok := node["Actual Rows"].(float64); ok && rows > 1 {
							t.Error("point query examined multiple originals", query.name, rows)
						}
					}
					if children, ok := node["Plans"].([]any); ok {
						for _, child := range children {
							inspect(child.(map[string]any))
						}
					}
				}
				inspect(plan[0].Plan)
				if query.name != "insert" && plan[0].Plan["Actual Rows"] != float64(query.rows) {
					t.Error("point-query result differs", query.name, plan[0].Plan["Actual Rows"])
				}
				t.Logf("tenant=%s sample=%d query=%s execution_ms=%f client_elapsed=%s plan=%s", selection.tenant, sample, query.name, plan[0].ExecutionTime, time.Since(started), wire)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
}
