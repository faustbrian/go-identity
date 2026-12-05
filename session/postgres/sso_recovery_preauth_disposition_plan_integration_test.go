//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestDisposedSSOPreAuthIssueQueryPlanAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	for _, source := range []migrations.Source{
		PreAuthMigrationSource{Schema: "session_store", Version: 25},
		PreAuthIssueMigrationSource{Schema: "session_store", Version: 26},
		SSORecoverySessionMigrationSource{Schema: "session_store", Version: 27},
		UserAnonymizeSSOPreAuthDispositionMigrationSource{Schema: "session_store", Version: 193, ValidationVersion: 194},
		UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource{Schema: "session_store", Version: 195},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native pre-auth disposition storage", err)
		}
		for _, step := range history {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				_ = rollbackSessionPlanSample(tx)
				t.Fatal("install native pre-auth disposition storage", err)
			}
			if err := tx.Commit(ctx); err != nil {
				_ = rollbackSessionPlanSample(tx)
				t.Fatal(err)
			}
		}
	}
	indexHistory, err := (UserAnonymizeSSOPreAuthRecipientIndexMigrationSource{Schema: "session_store", Version: 196}).Load(ctx)
	if err != nil || len(indexHistory) != 1 {
		t.Fatal("load native recipient index", err)
	}
	if _, err := pool.Raw().Exec(ctx, indexHistory[0].UpSQL()); err != nil {
		t.Fatal("install native recipient index outside a transaction", err)
	}

	// Retain the native physical tables, domains, indexes, checks and FKs.
	// Synthetic journal receipts satisfy storage shape only: this measures
	// the selector, not coordinator receipt validation or recovery authority.
	if _, err := pool.Raw().Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),
 CASE WHEN g<=19800 THEN 'preauth-plan-a' ELSE 'preauth-plan-b' END,
 'identity.session.preauth-issue',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,20000) g RETURNING command_id,tenant_id,purpose
)
INSERT INTO identity.commands
 (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
SELECT command_id,tenant_id,purpose,
 CASE WHEN command_id=decode(lpad(to_hex(19800),32,'0'),'hex') THEN 'pending' ELSE 'committed' END,
 1,1,command_id,now(),now(),now(),now(),
 CASE WHEN command_id<>decode(lpad(to_hex(19800),32,'0'),'hex') THEN 1 END,
 CASE WHEN command_id<>decode(lpad(to_hex(19800),32,'0'),'hex') THEN 'committed' END,
 CASE WHEN command_id<>decode(lpad(to_hex(19800),32,'0'),'hex') THEN decode('01','hex') END,
 CASE WHEN command_id<>decode(lpad(to_hex(19800),32,'0'),'hex') THEN now() END
FROM claims;
INSERT INTO session_store.preauth_transactions
 (tenant_id,flow_id,record,issued_at,expires_at,digest_version,digest,
 issued_version,version,state,command_id,fingerprint,generation,
 disposal_cascade_id,disposal_generation,disposal_record_sha256,disposal_profile_sha256)
SELECT CASE WHEN g<=19800 THEN 'preauth-plan-a' ELSE 'preauth-plan-b' END,
 lpad(g::text,21,'0')||'A',NULL,'2026-11-28T11:00:00.123456789Z','2026-11-28T11:05:00.123456789Z',
 1,sha256(convert_to('preauth-plan-'||g::text,'UTF8')),1,
 CASE WHEN g%2=0 THEN 3 ELSE 1 END,CASE WHEN g%2=0 THEN 'consumed' ELSE 'issued' END,
 CASE WHEN g%2=0 THEN decode(lpad(to_hex(g),32,'0'),'hex') END,
 CASE WHEN g%2=0 THEN decode(repeat('02',32),'hex') END,
 CASE WHEN g%2=0 THEN 1 END,
 'AgICAgICAgICAgICAgICAg',1,decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex')
FROM generate_series(1,20000) g;
INSERT INTO session_store.preauth_issuances
 (tenant_id,command_id,purpose,flow_id,record_digest,binding_digest)
SELECT tenant_id,decode(lpad(to_hex(g),32,'0'),'hex'),'identity.session.preauth-issue',
 flow_id,disposal_record_sha256,decode(repeat('05',32),'hex')
FROM session_store.preauth_transactions p
JOIN generate_series(1,20000) g ON p.flow_id=lpad(g::text,21,'0')||'A';
ANALYZE session_store.preauth_transactions;
ANALYZE session_store.preauth_issuances;
ANALYZE identity.commands;`); err != nil {
		t.Fatal("populate analyzed one-to-one pre-auth, issuance and journal corpus", err)
	}
	var flows, dense, sparse, consumed, issuances, commands, pending int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*),
 count(*) FILTER(WHERE tenant_id='preauth-plan-a'),count(*) FILTER(WHERE tenant_id='preauth-plan-b'),
 count(*) FILTER(WHERE state='consumed'),
 (SELECT count(*) FROM session_store.preauth_issuances),
 (SELECT count(*) FROM identity.commands),
 (SELECT count(*) FROM identity.commands WHERE state='pending')
FROM session_store.preauth_transactions`).Scan(&flows, &dense, &sparse, &consumed, &issuances, &commands, &pending); err != nil ||
		flows != 20000 || dense != 19800 || sparse != 200 || consumed != 10000 || issuances != 20000 || commands != 20000 || pending != 1 {
		t.Fatal("unexpected synthetic selector cardinalities", flows, dense, sparse, consumed, issuances, commands, pending, err)
	}
	var engine string
	if err := pool.Raw().QueryRow(ctx, `SELECT version()`).Scan(&engine); err != nil {
		t.Fatal("inspect selector engine", err)
	}
	t.Logf("engine=%s pgx_mode=%v; native migrated relations=20000 each dense_tenant=19800 sparse_tenant=200 disposed_flows=20000 consumed_flows=10000 pending_sources=1",
		engine, pool.Raw().Config().ConnConfig.DefaultQueryExecMode)
	t.Log("New statements, no predecessor baseline; normal unforced planner, analyzed synthetic rows, one discarded warmup and three warm serial EXPLAIN samples. All samples roll back. Setup and pool acquisition are excluded; client timing includes EXPLAIN and transfer. This is bounded SQL-work evidence, not receipt validation, complete recovery/cleaner execution, transaction latency/durability, cold-cache, concurrency or production throughput.")

	query := disposedSSOPreAuthIssueSQL("session_store")
	for _, test := range []struct {
		name, tenant string
		ordinal      uint64
		want         float64
	}{
		{"dense-disposed-issued", "preauth-plan-a", 1, 1},
		{"sparse-disposed-consumed", "preauth-plan-b", 20000, 1},
		{"missing-flow", "preauth-plan-a", 20001, 0},
		{"wrong-tenant", "preauth-plan-b", 1, 0},
		{"missing-tenant", "preauth-plan-absent", 1, 0},
		{"pending-source", "preauth-plan-a", 19800, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			command := make([]byte, 16)
			binary.BigEndian.PutUint64(command[8:], test.ordinal)
			args := []any{test.tenant, fmt.Sprintf("%021dA", test.ordinal), command}
			conn, err := pool.Raw().Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Release()
			for sample := range 4 {
				func() {
					tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback disposition selector sample", err)
						}
					}()
					plan := explainSSOPreAuthPointSample(t, ctx, tx, query, args, sample)
					if plan.ActualRows*plan.ActualLoops != test.want {
						t.Fatalf("selector returned %g rows, want %g", plan.ActualRows*plan.ActualLoops, test.want)
					}
					assertSSOPreAuthDispositionPointPlan(t, plan, "preauth_transactions", "preauth_issuances", "commands")
				}()
			}
		})
	}

	t.Run("sweep-point-statements", func(t *testing.T) {
		original, _, cookie, key := ssoRecoveryConsumeFixture(t, time.Date(2026, 11, 28, 11, 0, 0, 123456789, time.UTC))
		bound, err := original.SSORecoveryBindings()
		if err != nil {
			t.Fatal(err)
		}
		bound.Transaction.Binding.Intent.TenantID = "preauth-plan-a"
		bound.Transaction.Binding.ID = identity.PreAuthTransactionID(fmt.Sprintf("%021dA", 1))
		bound.Transaction.Cookie, err = cookie.SSORecoveryPreAuthDigest(key, bound.Transaction.Binding, bound.Scope)
		if err != nil {
			t.Fatal(err)
		}
		original, err = session.NewSSORecoveryPreAuthTransaction(bound)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := encodePreAuth(original)
		if err != nil {
			t.Fatal(err)
		}
		recordDigest := sha256.Sum256(payload)
		profileDigest := ssoRecoveryPreAuthProfileDigest(bound.Transaction.Binding.Intent.TenantID, bound.Transaction.Binding.ID, bound.Transaction.Binding.Intent, recordDigest)
		if tag, err := pool.Raw().Exec(ctx, `UPDATE session_store.preauth_transactions
 SET record=$3,digest_version=$4,digest=$5,disposal_cascade_id=NULL,disposal_generation=NULL,
 disposal_record_sha256=NULL,disposal_profile_sha256=NULL WHERE tenant_id=$1 AND flow_id=$2`,
			"preauth-plan-a", string(bound.Transaction.Binding.ID), payload, int64(bound.Transaction.Cookie.KeyVersion), bound.Transaction.Cookie.Sum[:]); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("retain one canonical intact SSO record in the populated corpus", err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.preauth_issuances SET record_digest=$3 WHERE tenant_id=$1 AND flow_id=$2`,
			"preauth-plan-a", string(bound.Transaction.Binding.ID), recordDigest[:]); err != nil {
			t.Fatal("retain matching original issuance digest", err)
		}
		recoveryPayload, err := encodeSSORecoverySession(ssoRecoveryStorageRecord(t, ssoRecoveryStorageFixture(t)))
		if err != nil {
			t.Fatal(err)
		}
		// Reused canonical bytes supply native row width; synthetic scalar keys
		// preserve the exact unique preauth access, not decoder/custody validity.
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sso_recovery_sessions
 (tenant_id,session_id,organization_id,recipient_id,consume_command_id,preauth_id,capability_id,
 origin,audience,policy_version,issued_at,expires_at,preauth_expires_at,capability_expires_at,digest_version,digest,record)
 SELECT tenant_id,flow_id,'preauth-plan-organization','preauth-plan-recipient',flow_id,flow_id,'grant-'||flow_id,
 'https://recovery.example.test','recovery-console',1,issued_at,'2026-11-28T11:04:00.123456789Z',
 expires_at,'2026-11-28T11:15:00.123456789Z',1,digest,$1 FROM session_store.preauth_transactions`, recoveryPayload); err != nil {
			t.Fatal("populate 20,000 native-width uniquely keyed recovery sessions", err)
		}
		if _, err := pool.Raw().Exec(ctx, `ANALYZE session_store.preauth_transactions;
 ANALYZE session_store.preauth_issuances; ANALYZE session_store.sso_recovery_sessions`); err != nil {
			t.Fatal("analyze intact issue and recovery-session corpus", err)
		}
		var recoveryRows int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.sso_recovery_sessions`).Scan(&recoveryRows); err != nil || recoveryRows != 20000 {
			t.Fatal("unexpected recovery-session corpus", recoveryRows, err)
		}
		flow := string(bound.Transaction.Binding.ID)
		for _, test := range []struct {
			name, query string
			args        []any
			want        float64
			relations   []string
		}{
			{"issue-intact-issued", ssoPreAuthSweepIssueSQL("session_store"), []any{"preauth-plan-a", flow}, 1, []string{"preauth_transactions", "preauth_issuances"}},
			{"consume-match", ssoPreAuthSweepConsumeSQL("session_store"), []any{"preauth-plan-a", flow}, 1, []string{"sso_recovery_sessions"}},
			{"consume-missing", ssoPreAuthSweepConsumeSQL("session_store"), []any{"preauth-plan-a", fmt.Sprintf("%021dA", 20001)}, 0, []string{"sso_recovery_sessions"}},
			{"dispose-intact-issued", ssoPreAuthSweepDisposeSQL("session_store"), []any{"preauth-plan-a", flow, "issued", payload, "AgICAgICAgICAgICAgICAg", "1", recordDigest[:], profileDigest[:]}, 0, []string{"preauth_transactions"}},
		} {
			t.Run(test.name, func(t *testing.T) {
				for sample := range 4 {
					func() {
						tx, err := pool.Raw().Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() {
							if err := rollbackSessionPlanSample(tx); err != nil {
								t.Error("rollback sweep point sample", err)
							}
						}()
						plan := explainSSOPreAuthPointSample(t, ctx, tx, test.query, test.args, sample)
						assertSSOPreAuthDispositionPointPlan(t, plan, test.relations...)
						if plan.ActualRows*plan.ActualLoops != test.want {
							t.Fatalf("point statement returned %g rows, want %g", plan.ActualRows*plan.ActualLoops, test.want)
						}
						switch test.name {
						case "issue-intact-issued":
							if plan.NodeType != "LockRows" {
								t.Fatal("issuance lookup omitted its native row-lock node")
							}
						case "dispose-intact-issued":
							var disposed bool
							if err := tx.QueryRow(ctx, `SELECT record IS NULL AND disposal_cascade_id=$3 AND disposal_generation=1
 AND disposal_record_sha256=$4 AND disposal_profile_sha256=$5 FROM session_store.preauth_transactions
 WHERE tenant_id=$1 AND flow_id=$2`, "preauth-plan-a", flow, "AgICAgICAgICAgICAgICAg", recordDigest[:], profileDigest[:]).Scan(&disposed); err != nil || !disposed {
								t.Fatal("instrumented point update did not dispose its single intact target", err)
							}
						}
					}()
				}
			})
		}
		var intact bool
		if err := pool.Raw().QueryRow(ctx, `SELECT record=$3 AND disposal_cascade_id IS NULL AND disposal_generation IS NULL
 AND disposal_record_sha256 IS NULL AND disposal_profile_sha256 IS NULL FROM session_store.preauth_transactions
 WHERE tenant_id=$1 AND flow_id=$2`, "preauth-plan-a", flow, payload).Scan(&intact); err != nil || !intact {
			t.Fatal("rollback failed to retain the original intact SSO record", err)
		}
	})
}

func explainSSOPreAuthPointSample(t *testing.T, ctx context.Context, tx pgx.Tx, query string, args []any, sample int) ssoPreAuthDispositionQueryPlan {
	t.Helper()
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	if sample == 0 {
		statement, err := tx.Prepare(ctx, "", query)
		if err != nil {
			t.Fatal("describe native point statement", err)
		}
		types := make([]string, len(args))
		for i, arg := range args {
			types[i] = fmt.Sprintf("%T", arg)
		}
		t.Logf("SQL=%s binding_types=%v parameter_oids=%v; values omitted", query, types, statement.ParamOIDs)
	}
	started := time.Now()
	var encoded []byte
	if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&encoded); err != nil {
		t.Fatal("measure exact native point statement", err)
	}
	elapsed := time.Since(started)
	var plans []struct {
		Plan          ssoPreAuthDispositionQueryPlan
		PlanningTime  float64 `json:"Planning Time"`
		ExecutionTime float64 `json:"Execution Time"`
	}
	if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode native point plan", err)
	}
	plan := plans[0]
	// Root buffer counters include child work; count once, not once per node.
	if plan.Plan.SharedHitBlocks+plan.Plan.SharedReadBlocks > 64 {
		t.Fatalf("point statement exceeded 64 root shared-buffer accesses: hit=%g read=%g", plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks)
	}
	if sample > 0 {
		t.Logf("warm_sample=%d returned=%g planning_ms=%g execution_ms=%g client_explain=%s root_shared_hit=%g root_shared_read=%g",
			sample, plan.Plan.ActualRows*plan.Plan.ActualLoops, plan.PlanningTime, plan.ExecutionTime, elapsed, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks)
	}
	if sample == 1 {
		var visit func(ssoPreAuthDispositionQueryPlan)
		visit = func(node ssoPreAuthDispositionQueryPlan) {
			examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck + node.RemovedJoinFilter) * node.ActualLoops
			t.Logf("node=%s relation=%s index=%s rows=%g loops=%g examined=%g", node.NodeType, node.Relation, node.Index, node.ActualRows, node.ActualLoops, examined)
			for _, child := range node.Plans {
				visit(child)
			}
		}
		visit(plan.Plan)
	}
	return plan.Plan
}

type ssoPreAuthDispositionQueryPlan struct {
	NodeType          string                           `json:"Node Type"`
	Relation          string                           `json:"Relation Name"`
	Index             string                           `json:"Index Name"`
	IndexCondition    string                           `json:"Index Cond"`
	ActualRows        float64                          `json:"Actual Rows"`
	ActualLoops       float64                          `json:"Actual Loops"`
	RemovedFilter     float64                          `json:"Rows Removed by Filter"`
	RemovedRecheck    float64                          `json:"Rows Removed by Index Recheck"`
	RemovedJoinFilter float64                          `json:"Rows Removed by Join Filter"`
	SharedHitBlocks   float64                          `json:"Shared Hit Blocks"`
	SharedReadBlocks  float64                          `json:"Shared Read Blocks"`
	Plans             []ssoPreAuthDispositionQueryPlan `json:"Plans"`
}

func assertSSOPreAuthDispositionPointPlan(t *testing.T, root ssoPreAuthDispositionQueryPlan, relations ...string) {
	t.Helper()
	seen := make(map[string]bool)
	var visit func(ssoPreAuthDispositionQueryPlan)
	visit = func(node ssoPreAuthDispositionQueryPlan) {
		examined := (node.ActualRows + node.RemovedFilter + node.RemovedRecheck + node.RemovedJoinFilter) * node.ActualLoops
		if node.ActualLoops > 1 || examined > 1 {
			t.Errorf("point work exceeded one candidate: node=%s relation=%s rows=%g loops=%g examined=%g", node.NodeType, node.Relation, node.ActualRows, node.ActualLoops, examined)
		}
		if node.Relation != "" && node.NodeType != "ModifyTable" {
			seen[node.Relation] = true
			keyed := node.Index != "" && strings.Contains(node.IndexCondition, "tenant_id")
			switch node.Relation {
			case "preauth_transactions":
				keyed = keyed && strings.Contains(node.IndexCondition, "flow_id")
			case "preauth_issuances":
				keyed = keyed && (strings.Contains(node.IndexCondition, "flow_id") || strings.Contains(node.IndexCondition, "command_id"))
			case "commands":
				keyed = keyed && strings.Contains(node.IndexCondition, "purpose") && strings.Contains(node.IndexCondition, "command_id")
			case "sso_recovery_sessions":
				keyed = keyed && strings.Contains(node.IndexCondition, "preauth_id")
			default:
				t.Errorf("point statement reached unexpected relation %s", node.Relation)
			}
			if !keyed || strings.Contains(node.NodeType, "Seq Scan") {
				t.Errorf("point statement lacks exact-key index access: node=%s relation=%s index=%s examined=%g", node.NodeType, node.Relation, node.Index, examined)
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(root)
	for _, relation := range relations {
		if !seen[relation] {
			t.Errorf("point plan omitted %s", relation)
		}
	}
}
