//go:build integration

package postgres

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSCIMDeletionUnstartedBulkChildClaimQueryAtScale(t *testing.T) {
	ctx, pool, _ := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims
(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields,retired)
SELECT decode('ab'||lpad(to_hex(n),30,'0'),'hex'),
 CASE WHEN n%2=0 THEN CASE WHEN n<=16000 THEN 'tenant-a' ELSE 'tenant-'||(n%40)::text END ELSE NULL END,
 CASE WHEN n%2=0 THEN 'identity.scim.user-delete' ELSE NULL END,
 CASE WHEN n%2=0 THEN decode(repeat('71',32),'hex') ELSE NULL END,
 CASE WHEN n%2=0 THEN 1 ELSE NULL END,
 CASE WHEN n%2=0 THEN decode('a0','hex') ELSE NULL END,n%2<>0
FROM generate_series(1,20000) n;
ANALYZE identity.identity_command_id_claims`); err != nil {
		t.Fatal("populate retained live and retired command claims", err)
	}
	var version, columnType string
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT pg_typeof(command_id)::text FROM identity.identity_command_id_claims LIMIT 1),
 (SELECT count(*) FROM identity.identity_command_id_claims)`).Scan(&version, &columnType, &count); err != nil || columnType != "bytea" || count != 20000 {
		t.Fatal("representative command claim fixture unavailable", version, columnType, count, err)
	}
	t.Logf("PostgreSQL %s; isolated 20,000 immutable claim IDs, 10,000 live/10,000 retired; live tenant skew 8,000/10,000 in tenant-a; SQL=%s", version, scimDeletionUnstartedBulkChildClaimSQL)
	for _, test := range []struct {
		name  string
		hexID string
		found bool
	}{
		{"first retired claim", "ab000000000000000000000000000001", true},
		{"last live claim", "ab000000000000000000000000004e20", true},
		{"missing before first claim", "aa000000000000000000000000000001", false},
		{"missing after last claim", "ab000000000000000000000000004e21", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			id, err := hex.DecodeString(test.hexID)
			if err != nil || len(id) != 16 {
				t.Fatal("invalid raw command ID fixture", err)
			}
			conn, err := pool.Raw().Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Release()
			tx, err := conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal(err)
			}
			read := func(bounded context.Context) {
				t.Helper()
				var found bool
				if err := tx.QueryRow(bounded, scimDeletionUnstartedBulkChildClaimSQL, id).Scan(&found); err != nil || found != test.found {
					t.Fatalf("claim existence=%t, want %t: %v", found, test.found, err)
				}
			}
			read(ctx)
			for sample := range 3 {
				var wire []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+scimDeletionUnstartedBulkChildClaimSQL, id).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []scimUnstartedBulkChildClaimPlan
				if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid claim query plan", err)
				}
				plan := plans[0]
				if plan.Plan.NodeType != "Result" || len(plan.Plan.Plans) != 1 || plan.Plan.ActualRows != 1 || plan.Plan.ActualLoops != 1 {
					t.Fatalf("expected one existence result over one PK seek: %s", wire)
				}
				seek := plan.Plan.Plans[0]
				wantRows := 0.0
				if test.found {
					wantRows = 1
				}
				// Both installed keys lead with command_id. The table's global
				// primary key bounds the match even on the composite access path.
				indexed := seek.IndexName == "identity_command_id_claims_pkey" ||
					seek.IndexName == "identity_command_id_claims_command_id_tenant_id_purpose_key"
				if (seek.NodeType != "Index Scan" && seek.NodeType != "Index Only Scan") || !indexed || !strings.Contains(seek.IndexCond, "command_id =") || len(seek.Plans) != 0 || seek.ActualLoops != 1 || seek.ActualRows != wantRows || seek.RowsRemovedByFilter != 0 || seek.HeapFetches > 1 {
					t.Fatalf("claim lookup did not remain an exact indexed command-ID seek: %s", wire)
				}
				blocks := plan.Plan.SharedHitBlocks + plan.Plan.SharedReadBlocks
				if blocks > 8 {
					t.Fatalf("one claim seek touched %g shared blocks, want at most 8: %s", blocks, wire)
				}
				bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
				start := time.Now()
				for range 12 {
					read(bounded)
				}
				elapsed := time.Since(start)
				cancel()
				t.Logf("sample=%d; raw ID binding=%T (%d bytes); one statement per observation; 12 warm isolated reads client total=%s; server instrumented execution=%gms, seek rows=%g loops=%g, root shared blocks=%g; no production/concurrency latency claim", sample+1, id, len(id), elapsed, plan.ExecutionTime, seek.ActualRows, seek.ActualLoops, blocks)
			}
		})
	}
}

type scimUnstartedBulkChildClaimPlan struct {
	Plan          scimUnstartedBulkChildClaimPlanNode `json:"Plan"`
	ExecutionTime float64                             `json:"Execution Time"`
}

type scimUnstartedBulkChildClaimPlanNode struct {
	NodeType            string                                `json:"Node Type"`
	IndexName           string                                `json:"Index Name"`
	IndexCond           string                                `json:"Index Cond"`
	ActualRows          float64                               `json:"Actual Rows"`
	ActualLoops         float64                               `json:"Actual Loops"`
	RowsRemovedByFilter float64                               `json:"Rows Removed by Filter"`
	HeapFetches         float64                               `json:"Heap Fetches"`
	SharedHitBlocks     float64                               `json:"Shared Hit Blocks"`
	SharedReadBlocks    float64                               `json:"Shared Read Blocks"`
	Plans               []scimUnstartedBulkChildClaimPlanNode `json:"Plans"`
}
