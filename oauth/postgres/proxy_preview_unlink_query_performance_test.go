//go:build integration && queryperformance

package postgres

import (
	"strings"
	"testing"
	"time"
)

// This measures only the selected opaque association projection. The genuine
// original unlink producer and retirement Work are a separate composed witness.
func TestProxyPreviewUnlinkAssociationQueryRemainsPointBounded(t *testing.T) {
	ctx, db := rpMigrationDatabase(t)
	if _, err := db.Exec(ctx, `CREATE SCHEMA proxy_unlink_perf`); err != nil {
		t.Fatal(err)
	}
	history, err := (ProxyPreviewAssociationMigrationSource{Schema: "proxy_unlink_perf", Version: 100}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO proxy_unlink_perf.proxy_preview_account_associations
SELECT CASE WHEN i<=16000 THEN 'dense' ELSE 'sparse-'||(i%40)::text END,'flow-'||i::text,
substring(sha256(convert_to('origin-'||i::text,'UTF8')) FROM 1 FOR 16),substring(sha256(convert_to('callback-'||i::text,'UTF8')) FROM 1 FOR 16),
'user-'||i::text,'account-'||i::text,3,7,2 FROM generate_series(1,20000)i;
ANALYZE proxy_unlink_perf.proxy_preview_account_associations`); err != nil {
		t.Fatal(err)
	}
	var engine string
	if err := db.QueryRow(ctx, `SELECT version()`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s;20k opaque associations,16k dense +40 sparse tenants; actual string,string,[]byte,[]byte bindings; warm isolated reads, not producer or production evidence", engine)
	for _, selection := range []struct{ tenant, flow string }{{"dense", "flow-1"}, {"sparse-1", "flow-16001"}} {
		var origin, callback []byte
		if err := db.QueryRow(ctx, `SELECT origin_command_id,callback_command_id FROM proxy_unlink_perf.proxy_preview_account_associations WHERE tenant_id=$1 AND flow_id=$2`, selection.tenant, selection.flow).Scan(&origin, &callback); err != nil {
			t.Fatal(err)
		}
		for _, missing := range []bool{false, true} {
			flow := selection.flow
			if missing {
				flow = "missing-flow"
			}
			args := []any{selection.tenant, flow, origin, callback}
			rows, err := db.Query(ctx, "EXPLAIN(ANALYZE,BUFFERS,TIMING OFF) "+proxyPreviewUnlinkAssociationSQL("proxy_unlink_perf"), args...)
			if err != nil {
				t.Fatal(err)
			}
			var plan strings.Builder
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				plan.WriteString(line)
				plan.WriteByte('\n')
			}
			err = rows.Err()
			rows.Close()
			if err != nil || strings.Contains(plan.String(), "Seq Scan") || !strings.Contains(plan.String(), "Index Cond") {
				t.Fatal("association lookup was not point-bound", err, plan.String())
			}
			started := time.Now()
			for range 8 {
				rows, err := db.Query(ctx, proxyPreviewUnlinkAssociationSQL("proxy_unlink_perf"), args...)
				if err != nil {
					t.Fatal(err)
				}
				n := 0
				for rows.Next() {
					n++
				}
				err = rows.Err()
				rows.Close()
				if err != nil || missing && n != 0 || !missing && n != 1 {
					t.Fatal("point projection returned another original", n, err)
				}
			}
			t.Logf("tenant=%s missing=%t eight warm projections=%s\n%s", selection.tenant, missing, time.Since(started), plan.String())
		}
	}
}
