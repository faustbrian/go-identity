//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestAnonymizedSSORecoverySweepQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installSSORecoveryStorage(t, ctx, pool)
	for _, source := range []migrations.Source{
		SSORecoverySessionUseMigrationSource{Schema: "session_store", Version: 26},
		UserAnonymizeSSORecoveryDispositionMigrationSource{Schema: "session_store", Version: 171, ValidationVersion: 172},
		UserAnonymizeSSORecoveryRecipientMigrationSource{Schema: "session_store", Version: 173},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native SSO recovery sweep storage", err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native SSO recovery sweep storage", err)
			}
		}
	}
	base := ssoRecoveryStorageFixture(t)
	payload, err := encodeSSORecoverySession(ssoRecoveryStorageRecord(t, base))
	if err != nil {
		t.Fatal("encode native-width recovery template", err)
	}
	recordDigest := sha256.Sum256(payload)
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `WITH corpus AS (
 SELECT g,lpad(g::text,21,'0')||'A' AS id,
 CASE WHEN g<=49000 THEN 'recovery-plan-a' ELSE 'recovery-plan-b' END AS tenant,
 CASE WHEN g BETWEEN 48901 AND 48903 THEN 'sparse'
      WHEN g BETWEEN 48904 AND 49000 THEN 'disposed-only' ELSE 'dense' END AS recipient,
 g<=30000 OR g BETWEEN 48904 AND 49000 AS disposed
 FROM generate_series(1,50000) g
)
INSERT INTO session_store.sso_recovery_sessions
 (tenant_id,session_id,organization_id,recipient_id,consume_command_id,preauth_id,capability_id,origin,audience,
 policy_version,issued_at,expires_at,preauth_expires_at,capability_expires_at,digest_version,digest,record,
 used_at,use_command_id,disposal_cascade_id,disposal_generation,disposal_record_sha256)
SELECT tenant,id,'recovery-plan-organization',recipient,id,id,'recovery-plan-grant-'||id,
 CASE WHEN NOT disposed THEN $1::text END,'identity.sso.enforcement.disable',1,
 '2026-11-28T11:00:00.123456789Z','2026-11-28T11:04:00.123456789Z',
 '2026-11-28T11:05:00.123456789Z','2026-11-28T11:15:00.123456789Z',1,
 sha256(convert_to('recovery-plan-'||g::text,'UTF8')),CASE WHEN NOT disposed THEN $2::bytea END,
 CASE WHEN g%2=1 THEN '2026-11-28T11:01:00.123456789Z' END,CASE WHEN g%2=1 THEN id END,
 CASE WHEN disposed THEN $3::text END,CASE WHEN disposed THEN 1 END,CASE WHEN disposed THEN $4::bytea END
FROM corpus`, base.Origin, payload, string(cascade), recordDigest[:]); err != nil {
		t.Fatal("seed skewed intact, disposed and one-use native recovery rows", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE session_store.sso_recovery_sessions`); err != nil {
		t.Fatal(err)
	}
	assertCorpus := func(t *testing.T) {
		t.Helper()
		var total, dense, sparse, foreign, disposed, used int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*),
 count(*) FILTER(WHERE tenant_id='recovery-plan-a' AND recipient_id='dense' AND record IS NOT NULL),
 count(*) FILTER(WHERE tenant_id='recovery-plan-a' AND recipient_id='sparse' AND record IS NOT NULL),
 count(*) FILTER(WHERE tenant_id='recovery-plan-b' AND recipient_id='dense' AND record IS NOT NULL),
 count(*) FILTER(WHERE record IS NULL AND origin IS NULL),count(*) FILTER(WHERE used_at IS NOT NULL)
 FROM session_store.sso_recovery_sessions`).Scan(&total, &dense, &sparse, &foreign, &disposed, &used); err != nil || total != 50000 || dense != 18900 || sparse != 3 || foreign != 1000 || disposed != 30097 || used != 25000 {
			t.Fatal("synthetic recovery corpus or rollback changed", total, dense, sparse, foreign, disposed, used, err)
		}
	}
	assertCorpus(t)
	var engine, columns, indexes string
	var recipientIndexBytes, allIndexBytes, heapBytes int64
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='session_store' AND table_name='sso_recovery_sessions'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='session_store' AND tablename='sso_recovery_sessions'),
 pg_relation_size('session_store.sso_recovery_sessions_recipient_order'),pg_indexes_size('session_store.sso_recovery_sessions'),
 pg_relation_size('session_store.sso_recovery_sessions')`).Scan(&engine, &columns, &indexes, &recipientIndexBytes, &allIndexBytes, &heapBytes); err != nil {
		t.Fatal("inspect measured recovery engine, types, indexes and storage", err)
	}
	t.Logf("engine=%s pgx_mode=%v; rows=50000 dense_intact=18900 sparse_intact=3 foreign_same_recipient_intact=1000 disposed=30097 used=25000; recipient_index_bytes=%d all_index_bytes=%d heap_bytes=%d; columns=%s; indexes:\n%s", engine, pool.Raw().Config().ConnConfig.DefaultQueryExecMode, recipientIndexBytes, allIndexBytes, heapBytes, columns, indexes)
	t.Log("Only the two new sweep statements are measured; they have no predecessor. Unchanged storage-reader point SQL has separate coverage. Native pgx bindings, unforced planner, analyzed synthetic native-width rows, one discarded warmup and three warm serial samples. Setup, verification and parameter description are excluded; client time includes EXPLAIN and transfer. Every sample and EXPLAIN write rolls back; dead tuples can remain. Reused canonical template bytes do not match every synthetic scalar projection: this is SQL work/scope/metadata proof, not actual recovery authority, committed-consume admission, canonical-row provenance, secret handling, a complete sweep, durability, cold-cache, concurrency, production distribution or churn/maintenance proof.")

	query := ssoRecoverySweepCandidatesSQL("session_store")
	for _, test := range []struct {
		name, tenant, recipient string
		limit, returned, first  int
	}{
		{"dense-at-cap", "recovery-plan-a", "dense", 32, 32, 30001},
		{"dense-lookahead", "recovery-plan-a", "dense", 33, 33, 30001},
		{"sparse-under-cap", "recovery-plan-a", "sparse", 33, 3, 48901},
		{"foreign-same-recipient", "recovery-plan-b", "dense", 33, 33, 49001},
		{"disposed-only", "recovery-plan-a", "disposed-only", 33, 0, 0},
		{"absent-recipient", "recovery-plan-a", "absent", 33, 0, 0},
		{"absent-tenant", "recovery-plan-absent", "dense", 33, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.recipient, int32(test.limit)}
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback recovery candidate sample", err)
						}
					}()
					plan := explainSSORecoverySweepPlan(t, ctx, tx, query, args, sample)
					assertAccountSetWorkPointPlan(t, plan, "sso_recovery_sessions", "recipient_id", test.limit)
					assertSSORecoverySweepAccess(t, plan, "sso_recovery_sessions_recipient_order", test.returned)
					if plan.ActualRows*plan.ActualLoops != float64(test.returned) || plan.SharedHitBlocks+plan.SharedReadBlocks > 256 {
						t.Fatalf("candidate query exceeded bounded row/buffer work: %+v", plan)
					}
					rows, err := tx.Query(ctx, query, args...)
					if err != nil {
						t.Fatal("read exact bounded recovery candidates", err)
					}
					ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
					if err != nil || len(ids) != test.returned {
						t.Fatal("recovery candidate cardinality changed", len(ids), test.returned, err)
					}
					for i, id := range ids {
						if id != fmt.Sprintf("%021dA", test.first+i) {
							t.Fatalf("candidate %d crossed tenant/recipient, disposed prefix or stable session order", i)
						}
					}
				}()
			}
		})
	}

	query = ssoRecoverySweepDisposeSQL("session_store")
	for _, test := range []struct {
		name, tenant, recipient string
		ordinal, consume        int
		matched                 int
	}{
		{"dispose-used-intact", "recovery-plan-a", "dense", 30001, 30001, 1},
		{"dispose-already-disposed", "recovery-plan-a", "dense", 1, 1, 0},
		{"dispose-wrong-recipient", "recovery-plan-a", "sparse", 30001, 30001, 0},
		{"dispose-wrong-tenant", "recovery-plan-b", "dense", 30001, 30001, 0},
		{"dispose-wrong-consume", "recovery-plan-a", "dense", 30001, 30002, 0},
		{"dispose-absent-session", "recovery-plan-a", "dense", 50001, 50001, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			id, consume := fmt.Sprintf("%021dA", test.ordinal), fmt.Sprintf("%021dA", test.consume)
			args := []any{test.tenant, test.recipient, id, consume, string(cascade), "2", recordDigest[:]}
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback recovery disposal sample", err)
						}
					}()
					const metadata = `to_jsonb(r)-'record'-'origin'-'disposal_cascade_id'-'disposal_generation'-'disposal_record_sha256'`
					var before, retained string
					if err := tx.QueryRow(ctx, `SELECT
 COALESCE((SELECT to_jsonb(r)::text FROM session_store.sso_recovery_sessions r WHERE tenant_id='recovery-plan-a' AND session_id=$1),''),
 COALESCE((SELECT (`+metadata+`)::text FROM session_store.sso_recovery_sessions r WHERE tenant_id='recovery-plan-a' AND session_id=$1),'')`, id).Scan(&before, &retained); err != nil {
						t.Fatal("snapshot exact synthetic recovery target", err)
					}
					plan := explainSSORecoverySweepPlan(t, ctx, tx, query, args, sample)
					inspectAdminRevokeAllQueryPlan(t, plan, "sso_recovery_sessions", 1)
					assertSSORecoverySweepAccess(t, plan, "", test.matched)
					if plan.SharedHitBlocks+plan.SharedReadBlocks > 128 {
						t.Fatalf("recovery disposal exceeded bounded buffer work: %+v", plan)
					}
					var valid bool
					if test.matched == 1 {
						err = tx.QueryRow(ctx, `SELECT record IS NULL AND origin IS NULL
 AND disposal_cascade_id=$2 AND disposal_generation=2 AND disposal_record_sha256=$3 AND (`+metadata+`)=$4::jsonb
 FROM session_store.sso_recovery_sessions r WHERE tenant_id='recovery-plan-a' AND session_id=$1`, id, string(cascade), recordDigest[:], retained).Scan(&valid)
					} else {
						err = tx.QueryRow(ctx, `SELECT COALESCE((SELECT to_jsonb(r)::text FROM session_store.sso_recovery_sessions r
 WHERE tenant_id='recovery-plan-a' AND session_id=$1),'')=$2`, id, before).Scan(&valid)
					}
					if err != nil || !valid {
						t.Fatal("disposal changed the wrong scope, payload/origin pair, original claims/digests/times or one-use metadata", err)
					}
					if tag, err := tx.Exec(ctx, query, args...); err != nil || tag.RowsAffected() != 0 {
						t.Fatal("recovery disposal replay or scope miss did not affect zero rows", err)
					}
				}()
			}
			assertCorpus(t)
		})
	}
	assertCorpus(t)
}

func explainSSORecoverySweepPlan(t *testing.T, ctx context.Context, tx pgx.Tx, query string, args []any, sample int) adminRevokePairQueryPlan {
	t.Helper()
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	if sample == 0 {
		statement, err := tx.Prepare(ctx, "", query)
		if err != nil {
			t.Fatal("describe exact recovery sweep parameters", err)
		}
		types := make([]string, len(args))
		for i, arg := range args {
			types[i] = fmt.Sprintf("%T", arg)
		}
		t.Logf("exact SQL=%s; native binding types=%v parameter_oids=%v; values omitted", query, types, statement.ParamOIDs)
	}
	started := time.Now()
	var encoded []byte
	if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&encoded); err != nil {
		t.Fatal("explain exact native recovery sweep query", err)
	}
	elapsed := time.Since(started)
	var plans []struct {
		Plan          adminRevokePairQueryPlan
		PlanningTime  float64 `json:"Planning Time"`
		ExecutionTime float64 `json:"Execution Time"`
	}
	if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode recovery sweep query plan", err)
	}
	plan := plans[0]
	if sample > 0 {
		t.Logf("warm_sample=%d planning_ms=%g execution_ms=%g client_explain=%s returned=%g root_shared_hit=%g root_shared_read=%g root_dirtied=%g root_written=%g", sample, plan.PlanningTime, plan.ExecutionTime, elapsed, plan.Plan.ActualRows*plan.Plan.ActualLoops, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks, plan.Plan.SharedDirtiedBlocks, plan.Plan.SharedWrittenBlocks)
	}
	return plan.Plan
}

func assertSSORecoverySweepAccess(t *testing.T, node adminRevokePairQueryPlan, orderedIndex string, matched int) {
	t.Helper()
	if orderedIndex != "" && strings.Contains(node.NodeType, "Sort") {
		t.Error("bounded recovery candidates sorted history instead of walking the recipient index")
	}
	if node.Relation == "sso_recovery_sessions" && strings.Contains(node.NodeType, "Scan") {
		// Both original unique claims bound disposal to one row; the planner
		// may choose tenant/session or tenant/consume-command access.
		validIndex := node.Index != "" && strings.Contains(node.IndexCondition, "tenant_id") &&
			(strings.Contains(node.IndexCondition, "session_id") || strings.Contains(node.IndexCondition, "consume_command_id"))
		if orderedIndex != "" {
			validIndex = node.Index == orderedIndex && strings.Contains(node.IndexCondition, "recipient_id")
		}
		examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck) * node.ActualLoops
		t.Logf("access=%s index=%s examined=%g matched=%g loops=%g", node.NodeType, node.Index, examined, node.ActualRows, node.ActualLoops)
		if !validIndex || node.ActualRows*node.ActualLoops != float64(matched) {
			t.Errorf("recovery sweep lost exact indexed work or matched the wrong scope: %+v; want matched=%d", node, matched)
		}
	}
	for _, child := range node.Plans {
		assertSSORecoverySweepAccess(t, child, orderedIndex, matched)
	}
}
