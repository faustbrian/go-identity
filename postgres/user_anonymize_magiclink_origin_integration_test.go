//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestAnonymizeMagicLinkDeliveryOriginReadsOnlyCommittedLocalOriginal(t *testing.T) {
	ctx, pool, _ := newAccountAuthorityStore(t)
	binding, _, _ := anonymizeMagicLinkOriginFixture(t)
	if _, err := pool.Raw().Exec(ctx, `WITH ids AS (
 SELECT decode('ac'||lpad(to_hex(i),30,'0'),'hex') id,
 CASE WHEN i<=16000 THEN $1 ELSE 'history-tenant-'||(i%40)::text END tenant,
 CASE WHEN i<=16000 OR i%2=0 THEN 'identity.magic-link.request' ELSE 'identity.password.reset-request' END purpose
 FROM generate_series(1,20000) i
), claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT id,tenant,purpose,decode(repeat('71',32),'hex'),1,'\xa0'::bytea FROM ids
 RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM claims`, string(binding.TenantID)); err != nil {
		t.Fatal("populate same-purpose hot tenant and mixed-purpose sparse history", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims`); err != nil {
		t.Fatal("analyze isolated history fixture", err)
	}
	var version, columns, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT pg_typeof(command_id)::text||','||pg_typeof(tenant_id)::text||','||pg_typeof(purpose)::text FROM identity.commands LIMIT 1),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='identity' AND tablename IN ('commands','identity_command_id_claims'))`).Scan(&version, &columns, &indexes); err != nil {
		t.Fatal("inspect native history schema", err)
	}
	t.Logf("PostgreSQL %s; 20k isolated rows, 16k same-purpose hot-tenant rows and 4k mixed-purpose rows over 40 tenants; column types=%s; indexes:\n%s\nSQL=%s", version, columns, indexes, magicLinkDeliveryOriginSQL)

	for _, state := range []string{"committed", "committed-sparse-tenant", "missing", "missing-journal", "retired", "unstarted", "pending", "aborted", "missing-plan", "foreign-tenant", "foreign-purpose"} {
		t.Run(state, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal(err)
			}
			b, plan, origin := anonymizeMagicLinkOriginFixture(t)
			if state == "committed-sparse-tenant" {
				b.TenantID, origin.TenantID = "sparse-tenant", "sparse-tenant"
			}
			wire, err := encodeFeaturePlan(b, origin.CommandFingerprint, plan)
			if err != nil {
				t.Fatal("freeze native original request", err)
			}
			id, err := base64.RawURLEncoding.Strict().DecodeString(string(origin.CommandID))
			if err != nil {
				t.Fatal(err)
			}
			safe := commandSafeFields(b, &plan.Feature.Operation)
			seedAnonymizeMagicLinkOriginHistory(t, ctx, tx, id, b, origin, safe, wire, state)
			found := state == "committed" || state == "committed-sparse-tenant"
			got, err := ReadMagicLinkDeliveryRecipientClass(ctx, tx, origin)
			if found {
				if err != nil || got != MagicLinkRecipientClassExisting {
					t.Fatalf("exact committed recipient: got %d, error %v", got, err)
				}
			} else {
				var unavailable identity.UnavailableError
				if got != MagicLinkRecipientClassUnspecified || !errors.As(err, &unavailable) {
					t.Fatalf("unavailable original returned recipient class %d, error %v", got, err)
				}
			}
			measureAnonymizeMagicLinkOriginHistory(t, ctx, tx, id, origin, found)
			// The reader borrows the admitted transaction; it must not finish it.
			var stillOpen bool
			if err := tx.QueryRow(ctx, `SELECT true`).Scan(&stillOpen); err != nil || !stillOpen {
				t.Fatal("borrowed transaction was closed by history reader", err)
			}
		})
	}
}

func seedAnonymizeMagicLinkOriginHistory(t *testing.T, ctx context.Context, tx pgx.Tx, id []byte, b identity.CommandBinding, origin MagicLinkDeliveryOrigin, safe, wire []byte, state string) {
	t.Helper()
	if state == "missing" {
		return
	}
	if state == "retired" {
		if _, err := tx.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,retired) VALUES($1,true)`, id); err != nil {
			t.Fatal("seed privacy-erased retired claim", err)
		}
		return
	}
	if state == "foreign-tenant" {
		b.TenantID = "foreign-tenant"
	}
	if state == "foreign-purpose" {
		b.OperationID = "identity.password.reset-request"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,$5)`,
		id, string(b.TenantID), b.OperationID, origin.CommandFingerprint[:], safe); err != nil {
		t.Fatal("seed retained original claim", err)
	}
	if state == "missing-journal" {
		return
	}
	if state == "unstarted" {
		if _, err := tx.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose,command_plan) VALUES($1,$2,$3,$4)`, id, string(b.TenantID), b.OperationID, wire); err != nil {
			t.Fatal("seed unstarted original", err)
		}
		return
	}
	journalState, class := "committed", any("committed")
	var receipt, resultVersion any = []byte{0xa0}, 1
	if state == "pending" {
		journalState, class, receipt, resultVersion = "pending", nil, nil, nil
	}
	if state == "aborted" {
		journalState, class = "aborted", "denied"
	}
	if state == "missing-plan" {
		wire = nil
	}
	const insert = `WITH ts AS(SELECT clock_timestamp() AS now)
INSERT INTO identity.commands(command_id,tenant_id,purpose,command_plan,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,terminal_at,terminal_class,result_version,result)
SELECT $1,$2,$3,$4,$5,$6::numeric,$6::numeric,decode(repeat('11',16),'hex'),now+interval '1 minute',now,now,now,CASE WHEN $5='pending' THEN NULL ELSE now END,$7,$8,$9 FROM ts`
	if _, err := tx.Exec(ctx, insert, id, string(b.TenantID), b.OperationID, wire, journalState, strconv.FormatUint(origin.CommandGeneration, 10), class, resultVersion, receipt); err != nil {
		t.Fatal("seed native original journal shape", err)
	}
}

func measureAnonymizeMagicLinkOriginHistory(t *testing.T, ctx context.Context, tx pgx.Tx, id []byte, origin MagicLinkDeliveryOrigin, found bool) {
	t.Helper()
	args := []any{id, string(origin.TenantID), "identity.magic-link.request"}
	for sample := range 3 {
		var wire []byte
		if err := tx.QueryRow(ctx, `EXPLAIN(ANALYZE,BUFFERS,TIMING OFF,FORMAT JSON) `+magicLinkDeliveryOriginSQL, args...).Scan(&wire); err != nil {
			t.Fatal("measure normal-planner native history lookup", err)
		}
		var plans []struct {
			Plan          anonymizeMagicLinkOriginPlanNode `json:"Plan"`
			ExecutionTime float64                          `json:"Execution Time"`
		}
		if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
			t.Fatal("invalid original history query plan", err)
		}
		wantRows := float64(0)
		if found {
			wantRows = 1
		}
		if plans[0].Plan.ActualRows != wantRows {
			t.Fatalf("history SELECT returned wrong row count: %s", wire)
		}
		seeks := 0
		var check func(anonymizeMagicLinkOriginPlanNode)
		check = func(node anonymizeMagicLinkOriginPlanNode) {
			if node.RelationName != "" {
				seeks++
				indexed := node.NodeType == "Index Scan" || node.NodeType == "Index Only Scan"
				if !indexed || !strings.Contains(node.IndexCond, "command_id =") || node.ActualRows > 1 || node.ActualLoops > 1 || node.RowsRemovedByFilter > 1 {
					t.Fatalf("original lookup scanned history instead of seeking exact command: %s", wire)
				}
			}
			for _, child := range node.Plans {
				check(child)
			}
		}
		check(plans[0].Plan)
		if seeks != 2 {
			t.Fatalf("expected an exact seek in both claims and journal: %s", wire)
		}
		start := time.Now()
		for range 12 {
			var safe, fingerprint, plan []byte
			var generation string
			err := tx.QueryRow(ctx, magicLinkDeliveryOriginSQL, args...).Scan(&safe, &fingerprint, &plan, &generation)
			if found && err != nil || !found && !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("unexpected warm native history result", err)
			}
		}
		t.Logf("sample=%d; native bindings=%T,%T,%T; one SELECT per observation; 12 warm client reads total=%s; instrumented server execution=%gms; isolated warm-cache proof only, no production/concurrency latency claim; plan=%s", sample+1, args[0], args[1], args[2], time.Since(start), plans[0].ExecutionTime, wire)
	}
}

type anonymizeMagicLinkOriginPlanNode struct {
	NodeType            string                             `json:"Node Type"`
	RelationName        string                             `json:"Relation Name"`
	IndexCond           string                             `json:"Index Cond"`
	ActualRows          float64                            `json:"Actual Rows"`
	ActualLoops         float64                            `json:"Actual Loops"`
	RowsRemovedByFilter float64                            `json:"Rows Removed by Filter"`
	Plans               []anonymizeMagicLinkOriginPlanNode `json:"Plans"`
}
