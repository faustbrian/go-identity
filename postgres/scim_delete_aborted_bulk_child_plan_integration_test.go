//go:build integration

package postgres

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestSCIMDeletionAbortedBulkChildRetainedObservationAtScale(t *testing.T) {
	ctx, pool, _ := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims
(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields,retired)
SELECT decode('ac'||lpad(to_hex(n),30,'0'),'hex'),
 CASE WHEN n%2=0 THEN CASE WHEN n<=16000 THEN 'tenant-a' ELSE 'tenant-'||(n%40)::text END ELSE NULL END,
 CASE WHEN n%2=0 THEN 'identity.scim.user-delete' ELSE NULL END,
 CASE WHEN n%2=0 THEN decode(repeat('71',32),'hex') ELSE NULL END,
 CASE WHEN n%2=0 THEN 1 ELSE NULL END,
 CASE WHEN n%2=0 THEN decode('a0','hex') ELSE NULL END,n%2<>0
FROM generate_series(1,20000) n;
WITH instant AS (SELECT clock_timestamp() AS now)
INSERT INTO identity.commands
(command_id,tenant_id,purpose,command_plan,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,terminal_at,terminal_class,result_version,result)
SELECT command_id,tenant_id,purpose,decode('a0','hex'),'aborted',1,1,
 decode(repeat('11',16),'hex'),now+interval '1 minute',now,now,now,now,'denied',1,decode('a0','hex')
FROM identity.identity_command_id_claims CROSS JOIN instant
WHERE NOT retired AND command_id<>decode('ac000000000000000000000000004e20','hex');
ANALYZE identity.identity_command_id_claims; ANALYZE identity.commands`); err != nil {
		t.Fatal("populate retained claims and exact scoped aborted journals", err)
	}
	var version, claimType, journalType string
	var claims, journals int
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT pg_typeof(command_id)::text FROM identity.identity_command_id_claims LIMIT 1),
 (SELECT pg_typeof(command_id)::text FROM identity.commands LIMIT 1),
 (SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM identity.commands)`).Scan(&version, &claimType, &journalType, &claims, &journals); err != nil || claimType != "bytea" || journalType != "bytea" || claims != 20000 || journals != 9999 {
		t.Fatal("representative retained observation fixture unavailable", version, claimType, journalType, claims, journals, err)
	}
	t.Logf("PostgreSQL %s; isolated 20,000 claims (10,000 live/10,000 retired), 9,999 exact scoped aborted journals; 8,000 live claims in tenant-a; SQL=%s", version, retainedCommandObservationSQL)
	for _, test := range []struct {
		name       string
		hexID      string
		tenant     string
		claimed    bool
		retired    bool
		journalled bool
	}{
		{name: "aborted child in dense tenant", hexID: "ac000000000000000000000000000002", tenant: "tenant-a", claimed: true, journalled: true},
		{name: "aborted child in sparse tenant", hexID: "ac000000000000000000000000004e1e", tenant: "tenant-38", claimed: true, journalled: true},
		{name: "live claim without journal", hexID: "ac000000000000000000000000004e20", tenant: "tenant-0", claimed: true},
		{name: "retired claim", hexID: "ac000000000000000000000000000001", claimed: true, retired: true},
		{name: "missing before first claim", hexID: "ab000000000000000000000000000001"},
		{name: "missing after last claim", hexID: "ac000000000000000000000000004e21"},
	} {
		t.Run(test.name, func(t *testing.T) {
			id, err := hex.DecodeString(test.hexID)
			if err != nil || len(id) != 16 {
				t.Fatal("invalid raw command ID fixture", err)
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='1s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal(err)
			}
			read := func(bounded context.Context) {
				t.Helper()
				var observed commandObservation
				err := observed.scan(tx.QueryRow(bounded, retainedCommandObservationSQL, id).Scan)
				if !test.claimed {
					if err != pgx.ErrNoRows {
						t.Fatalf("missing claim returned an observation: %v", err)
					}
					return
				}
				if err != nil || observed.retired != test.retired || observed.tenant != test.tenant {
					t.Fatalf("retained claim binding/retirement mismatch: %v", err)
				}
				if !test.retired && observed.purpose != "identity.scim.user-delete" {
					t.Fatal("live claim purpose changed during observation")
				}
				if test.journalled {
					if observed.state == nil || *observed.state != "aborted" || observed.resultVersion == nil || *observed.resultVersion != 1 || observed.class == nil || *observed.class != "denied" {
						t.Fatal("exact scoped aborted journal was not observed")
					}
				} else if observed.state != nil || observed.resultVersion != nil || observed.class != nil || observed.result != nil || observed.plan != nil {
					t.Fatal("unmatched claim acquired journal metadata")
				}
			}
			read(ctx)
			for sample := range 3 {
				var wire []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+retainedCommandObservationSQL, id).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plans []scimUnstartedBulkChildClaimPlan
				if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid retained observation query plan", err)
				}
				plan := plans[0]
				wantClaimRows, wantJournalRows := 0.0, 0.0
				if test.claimed {
					wantClaimRows = 1
				}
				if test.journalled {
					wantJournalRows = 1
				}
				if plan.Plan.NodeType != "Nested Loop" || len(plan.Plan.Plans) != 2 || plan.Plan.ActualRows != wantClaimRows || plan.Plan.ActualLoops != 1 {
					t.Fatalf("expected one retained observation over two exact seeks: %s", wire)
				}
				claim, journal := plan.Plan.Plans[0], plan.Plan.Plans[1]
				claimIndexed := claim.IndexName == "identity_command_id_claims_pkey" || claim.IndexName == "identity_command_id_claims_command_id_tenant_id_purpose_key"
				claimIndexScan := claim.NodeType == "Index Scan" || claim.NodeType == "Index Only Scan"
				claimBounded := len(claim.Plans) == 0 && claim.ActualLoops == 1 && claim.ActualRows == wantClaimRows && claim.RowsRemovedByFilter == 0 && claim.HeapFetches <= 1
				if !claimIndexScan || !claimIndexed || !strings.Contains(claim.IndexCond, "command_id =") || !claimBounded {
					t.Fatalf("claim lookup did not remain an exact indexed ID seek: %s", wire)
				}
				journalIndexScan := journal.NodeType == "Index Scan" || journal.NodeType == "Index Only Scan"
				tenantCompared := strings.Contains(journal.IndexCond, "tenant_id =") ||
					strings.Contains(journal.IndexCond, "(tenant_id)::text = (c.tenant_id)::text")
				journalScoped := strings.Contains(journal.IndexCond, "command_id =") && tenantCompared && strings.Contains(journal.IndexCond, "purpose =")
				journalBounded := len(journal.Plans) == 0 && journal.ActualLoops <= 1 && journal.ActualRows == wantJournalRows && journal.RowsRemovedByFilter == 0 && journal.HeapFetches <= 1
				if !journalIndexScan || journal.IndexName != "commands_pkey" || !journalScoped || !journalBounded {
					t.Fatalf("journal lookup did not remain an exact tenant/purpose/ID seek: %s", wire)
				}
				blocks := plan.Plan.SharedHitBlocks + plan.Plan.SharedReadBlocks
				if blocks > 16 {
					t.Fatalf("two exact seeks touched %g shared blocks, want at most 16: %s", blocks, wire)
				}
				bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
				start := time.Now()
				for range 12 {
					read(bounded)
				}
				elapsed := time.Since(start)
				cancel()
				t.Logf("sample=%d; native ID=%T (%d bytes); one statement per observation; 12 warm isolated reads client total=%s; server instrumented execution=%gms; claim rows/loops=%g/%g, journal rows/loops=%g/%g, root shared blocks=%g; synthetic storage shapes, not receipt validation, whole-Work, production, cold-cache or concurrency latency proof", sample+1, id, len(id), elapsed, plan.ExecutionTime, claim.ActualRows, claim.ActualLoops, journal.ActualRows, journal.ActualLoops, blocks)
			}
		})
	}
}
