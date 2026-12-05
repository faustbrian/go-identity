//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func TestAnonymizedOrganizationSelectionSnapshotQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	for _, source := range []migrations.Source{
		OrganizationSelectionMigrationSource{Schema: "session_store", Version: 31},
		UserAnonymizeOrganizationSelectionSubjectMigrationSource{Schema: "session_store", Version: 170},
		UserAnonymizeOrganizationSelectionDispositionMigrationSource{Schema: "session_store", Version: 171, ValidationVersion: 172},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native organization-selection history", err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native organization-selection history", err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES
 ('selection-plan-a','dense','active',1),('selection-plan-a','sparse','active',1),('selection-plan-b','dense','active',1)`); err != nil {
		t.Fatal("seed synthetic organization-selection owners", err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	_, record := anonymousSessionMappingFixture(t)
	payload, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	var sourceJSON, successorJSON string
	if err := pool.Raw().QueryRow(ctx, `SELECT $1::jsonb::text,($1::jsonb||jsonb_build_object('Version',2))::text`, pgx.QueryExecModeExec, string(payload)).Scan(&sourceJSON, &successorJSON); err != nil {
		t.Fatal("normalize native-width synthetic snapshot pair", err)
	}
	if _, err := pool.Raw().Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),CASE WHEN g<=49000 THEN 'selection-plan-a' ELSE 'selection-plan-b' END,
 'identity.organization.active-set',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,50000) g RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims`); err != nil {
		t.Fatal("seed 50,000 native organization-selection command parents", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.organization_selections
 (tenant_id,command_id,purpose,user_id,session_id,before_version,after_version,
 binding_digest,source_digest,successor_digest,source_record,successor_record,disposal_cascade_id,disposal_generation)
 SELECT CASE WHEN g<=49000 THEN 'selection-plan-a' ELSE 'selection-plan-b' END,
 decode(lpad(to_hex(g),32,'0'),'hex'),'identity.organization.active-set',
 CASE WHEN g BETWEEN 48901 AND 48903 THEN 'sparse' ELSE 'dense' END,'selection-session-'||g::text,1,2,
 decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),
 CASE WHEN g<=30000 OR g BETWEEN 48904 AND 49000 THEN NULL ELSE $1::jsonb END,
 CASE WHEN g<=30000 OR g BETWEEN 48904 AND 49000 THEN NULL ELSE $1::jsonb||jsonb_build_object('Version',2) END,
 CASE WHEN g<=30000 OR g BETWEEN 48904 AND 49000 THEN $2::text END,
 CASE WHEN g<=30000 OR g BETWEEN 48904 AND 49000 THEN 1 END
 FROM generate_series(1,50000) g`, pgx.QueryExecModeExec, string(payload), string(cascade)); err != nil {
		t.Fatal("seed native-width skewed intact and disposed organization selections", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE session_store.organization_selections`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var subjectIndexBytes, allIndexBytes, heapBytes int64
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
  FROM information_schema.columns WHERE table_schema='session_store' AND table_name='organization_selections'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='session_store' AND tablename='organization_selections'),
 pg_relation_size('session_store.organization_selections_subject_order'),pg_indexes_size('session_store.organization_selections'),
 pg_relation_size('session_store.organization_selections')`).Scan(&engine, &columns, &indexes, &subjectIndexBytes, &allIndexBytes, &heapBytes); err != nil {
		t.Fatal("inspect real engine, native column types, installed indexes and storage", err)
	}
	assertCorpus := func(t *testing.T) {
		t.Helper()
		var total, dense, sparse, foreign, disposed int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*),
 count(*) FILTER(WHERE tenant_id='selection-plan-a' AND user_id='dense' AND source_record IS NOT NULL),
 count(*) FILTER(WHERE tenant_id='selection-plan-a' AND user_id='sparse' AND source_record IS NOT NULL),
 count(*) FILTER(WHERE tenant_id='selection-plan-b' AND user_id='dense' AND source_record IS NOT NULL),
 count(*) FILTER(WHERE source_record IS NULL AND successor_record IS NULL)
 FROM session_store.organization_selections`).Scan(&total, &dense, &sparse, &foreign, &disposed); err != nil || total != 50000 || dense != 18900 || sparse != 3 || foreign != 1000 || disposed != 30097 {
			t.Fatal("synthetic organization-selection corpus or rollback changed", total, dense, sparse, foreign, disposed, err)
		}
	}
	assertCorpus(t)
	t.Logf("engine=%s; selections=50000 dense_intact=18900 sparse_intact=3 foreign_same_subject_intact=1000 disposed=30097; subject_index_bytes=%d all_indexes_bytes=%d heap_bytes=%d; columns=%s; indexes:\n%s", engine, subjectIndexBytes, allIndexBytes, heapBytes, columns, indexes)
	t.Log("Exact production candidate, point-disposal and history SQL with Work binary bindings; unforced planner, analyzed synthetic corpus, one discarded warmup and three warm EXPLAIN samples per case. New queries have no predecessor. Setup and verification excluded; client time includes EXPLAIN, encoding and transfer. Every sample rolls back, including EXPLAIN mutations; rolled-back writes leave synthetic dead tuples. Rows have native constraints and snapshot width, not actual organization admission, session ownership or receipt provenance. No complete cleaner, Reference composition, recovery authorization, commit/durability, cold-cache, contention, production-scale distribution, churn-equilibrium or throughput claim. Index bytes describe this corpus, not projected build, WAL or maintenance cost.")

	candidateSQL := organizationSelectionSnapshotCandidatesSQL("session_store")
	for _, test := range []struct {
		name, tenant, user     string
		limit, returned, first int
	}{
		{"dense-one", "selection-plan-a", "dense", 1, 1, 30001},
		{"dense-at-cap", "selection-plan-a", "dense", 32, 32, 30001},
		{"dense-lookahead", "selection-plan-a", "dense", 33, 33, 30001},
		{"sparse-at-cap", "selection-plan-a", "sparse", 3, 3, 48901},
		{"sparse-under-cap", "selection-plan-a", "sparse", 32, 3, 48901},
		{"foreign-same-subject", "selection-plan-b", "dense", 33, 33, 49001},
		{"missing-subject", "selection-plan-a", "absent", 33, 0, 0},
		{"missing-tenant", "selection-plan-missing", "dense", 33, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.user, int32(test.limit)}
			t.Logf("exact candidate SQL=%s; native values=%v types=string/string/int32 binary OID25/OID25/OID23", candidateSQL, args)
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback organization-selection candidate sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					plan := explainOrganizationSelectionPlan(t, ctx, tx, candidateSQL, args, sample)
					assertAccountSetWorkPointPlan(t, plan, "organization_selections", "user_id", test.limit)
					assertOrganizationSelectionSubjectOrderPlan(t, plan)
					if plan.ActualRows*plan.ActualLoops != float64(test.returned) || plan.SharedHitBlocks+plan.SharedReadBlocks > 256 {
						t.Fatalf("candidate query exceeded bounded row/buffer work: %+v", plan)
					}
					rows, err := accountSetWorkPlanQuery(ctx, tx, candidateSQL, args...)
					if err != nil {
						t.Fatal("read exact bounded organization-selection candidates", err)
					}
					type candidate struct {
						command                []byte
						session, before, after string
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate, error) {
						var out candidate
						err := row.Scan(&out.command, &out.session, &out.before, &out.after)
						return out, err
					})
					if err != nil || len(selected) != test.returned {
						t.Fatal("candidate cardinality changed", len(selected), test.returned, err)
					}
					for i, got := range selected {
						ordinal := test.first + i
						command := make([]byte, 16)
						binary.BigEndian.PutUint64(command[8:], uint64(ordinal))
						if !bytes.Equal(got.command, command) || got.session != fmt.Sprintf("selection-session-%d", ordinal) || got.before != "1" || got.after != "2" {
							t.Fatalf("candidate %d changed ordered command/session/version identity: %+v", i, got)
						}
					}
				}()
			}
		})
	}

	disposeSQL := organizationSelectionSnapshotDisposeSQL("session_store")
	for _, test := range []struct {
		name, tenant, user string
		ordinal            uint64
		matched            int
	}{
		{"dispose-dense", "selection-plan-a", "dense", 30001, 1},
		{"dispose-sparse", "selection-plan-a", "sparse", 48901, 1},
		{"dispose-foreign", "selection-plan-b", "dense", 49001, 1},
		{"dispose-already-disposed", "selection-plan-a", "dense", 1, 0},
		{"dispose-wrong-subject", "selection-plan-a", "sparse", 30001, 0},
		{"dispose-wrong-tenant", "selection-plan-b", "dense", 30001, 0},
		{"dispose-missing-command", "selection-plan-a", "dense", 50001, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			command := make([]byte, 16)
			binary.BigEndian.PutUint64(command[8:], test.ordinal)
			args := []any{test.tenant, test.user, command, string(cascade), "2"}
			t.Logf("exact disposal SQL=%s; native values=%v types=string/string/[]byte/string/string binary OID25/OID25/OID17/OID25/OID25", disposeSQL, args)
			targetTenant := "selection-plan-a"
			if test.ordinal > 49000 {
				targetTenant = "selection-plan-b"
			}
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback organization-selection disposal sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					const retainedMetadata = `to_jsonb(u)-'source_record'-'successor_record'-'disposal_cascade_id'-'disposal_generation'`
					var before, metadata string
					if err := tx.QueryRow(ctx, `SELECT
 COALESCE((SELECT to_jsonb(u)::text FROM session_store.organization_selections u WHERE tenant_id=$1 AND command_id=$2),''),
 COALESCE((SELECT (`+retainedMetadata+`)::text FROM session_store.organization_selections u WHERE tenant_id=$1 AND command_id=$2),'')`, targetTenant, command).Scan(&before, &metadata); err != nil {
						t.Fatal("snapshot exact synthetic disposal target", err)
					}
					plan := explainOrganizationSelectionPlan(t, ctx, tx, disposeSQL, args, sample)
					assertAccountSetWorkPointPlan(t, plan, "organization_selections", "command_id", 1)
					assertOrganizationSelectionDisposalPointPlan(t, plan, test.matched)
					if plan.SharedHitBlocks+plan.SharedReadBlocks > 128 {
						t.Fatalf("point disposal exceeded bounded buffer work: %+v", plan)
					}
					var valid bool
					if test.matched == 1 {
						err = tx.QueryRow(ctx, `SELECT source_record IS NULL AND successor_record IS NULL
 AND disposal_cascade_id=$3 AND disposal_generation=2 AND (`+retainedMetadata+`)=$4::jsonb
 FROM session_store.organization_selections u WHERE tenant_id=$1 AND command_id=$2`, targetTenant, command, string(cascade), metadata).Scan(&valid)
					} else {
						err = tx.QueryRow(ctx, `SELECT COALESCE((SELECT to_jsonb(u)::text
 FROM session_store.organization_selections u WHERE tenant_id=$1 AND command_id=$2),'')=$3`, targetTenant, command, before).Scan(&valid)
					}
					if err != nil || !valid {
						t.Fatal("point disposal changed the wrong scope, retained digests/metadata or snapshot pair", valid, err)
					}
					rows, err := accountSetWorkPlanQuery(ctx, tx, disposeSQL, args...)
					if err != nil {
						t.Fatal("execute exact no-op disposal replay or scope miss", err)
					}
					for rows.Next() {
						t.Error("non-returning disposal unexpectedly returned a row")
					}
					rows.Close()
					if err := rows.Err(); err != nil || rows.CommandTag().RowsAffected() != 0 {
						t.Fatal("disposal replay or scope miss did not affect zero rows", rows.CommandTag(), err)
					}
				}()
			}
			assertCorpus(t)
		})
	}

	historySQL := organizationSelectionHistorySQL(pgx.Identifier{"session_store"}.Sanitize())
	for _, test := range []struct {
		name, tenant, user string
		ordinal            uint64
		returned           int
		disposed           bool
	}{
		{"history-intact", "selection-plan-a", "dense", 30001, 1, false},
		{"history-sparse", "selection-plan-a", "sparse", 48901, 1, false},
		{"history-disposed", "selection-plan-a", "dense", 1, 1, true},
		{"history-foreign", "selection-plan-b", "dense", 49001, 1, false},
		{"history-wrong-tenant", "selection-plan-b", "dense", 30001, 0, false},
		{"history-missing-command", "selection-plan-a", "dense", 50001, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			command := make([]byte, 16)
			binary.BigEndian.PutUint64(command[8:], test.ordinal)
			args := []any{test.tenant, command}
			t.Logf("exact history SQL=%s; native values=%v types=string/[]byte binary OID25/OID17", historySQL, args)
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error("rollback organization-selection history sample", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					plan := explainOrganizationSelectionPlan(t, ctx, tx, historySQL, args, sample)
					assertAccountSetWorkPointPlan(t, plan, "organization_selections", "command_id", 1)
					if plan.ActualRows*plan.ActualLoops != float64(test.returned) || plan.Index != "organization_selections_pkey" || plan.SharedHitBlocks+plan.SharedReadBlocks > 64 {
						t.Fatalf("history reader lost exact scoped primary-key work: %+v", plan)
					}
					rows, err := accountSetWorkPlanQuery(ctx, tx, historySQL, args...)
					if err != nil {
						t.Fatal("read exact organization-selection history", err)
					}
					type history struct {
						purpose, user, session, before, after            string
						binding, source, successor, sourceJSON, nextJSON []byte
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (history, error) {
						var out history
						err := row.Scan(&out.purpose, &out.user, &out.session, &out.before, &out.after, &out.binding, &out.source, &out.successor, &out.sourceJSON, &out.nextJSON)
						return out, err
					})
					if err != nil || len(selected) != test.returned {
						t.Fatal("history cardinality changed", len(selected), test.returned, err)
					}
					for _, got := range selected {
						if got.purpose != "identity.organization.active-set" || got.user != test.user || got.session != fmt.Sprintf("selection-session-%d", test.ordinal) || got.before != "1" || got.after != "2" || !bytes.Equal(got.binding, bytes.Repeat([]byte{1}, 32)) || !bytes.Equal(got.source, bytes.Repeat([]byte{2}, 32)) || !bytes.Equal(got.successor, bytes.Repeat([]byte{3}, 32)) {
							t.Fatal("history reader changed retained command identity or digests")
						}
						if test.disposed {
							if got.sourceJSON != nil || got.nextJSON != nil {
								t.Fatal("disposed history retained snapshot data")
							}
						} else if string(got.sourceJSON) != sourceJSON || string(got.nextJSON) != successorJSON {
							t.Fatal("intact history changed the snapshot pair")
						}
					}
				}()
			}
		})
	}
	assertCorpus(t)
}

func explainOrganizationSelectionPlan(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, args []any, sample int) adminRevokePairQueryPlan {
	t.Helper()
	started := time.Now()
	rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...)
	if err != nil {
		t.Fatal("explain exact organization-selection query", err)
	}
	var encoded []byte
	err = readSessionAdmission(rows, &encoded)
	rows.Close()
	elapsed := time.Since(started)
	if err != nil {
		t.Fatal("read organization-selection query plan", err)
	}
	var plans []struct {
		Plan          adminRevokePairQueryPlan
		PlanningTime  float64 `json:"Planning Time"`
		ExecutionTime float64 `json:"Execution Time"`
	}
	if err := json.Unmarshal(encoded, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode organization-selection query plan", err)
	}
	plan := plans[0]
	if sample > 0 {
		t.Logf("warm_sample=%d planning_ms=%g execution_ms=%g client_explain=%s returned=%g root_shared_hit=%g root_shared_read=%g root_dirtied=%g root_written=%g", sample, plan.PlanningTime, plan.ExecutionTime, elapsed, plan.Plan.ActualRows*plan.Plan.ActualLoops, plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks, plan.Plan.SharedDirtiedBlocks, plan.Plan.SharedWrittenBlocks)
	}
	return plan.Plan
}

func assertOrganizationSelectionSubjectOrderPlan(t *testing.T, node adminRevokePairQueryPlan) {
	t.Helper()
	if strings.Contains(node.NodeType, "Sort") {
		t.Error("ordered selection LIMIT sorted retained history instead of walking its partial index")
	}
	if node.Relation == "organization_selections" && strings.Contains(node.NodeType, "Scan") {
		if node.Index != "organization_selections_subject_order" || !strings.Contains(node.IndexCondition, "tenant_id") || !strings.Contains(node.IndexCondition, "user_id") {
			t.Errorf("selection candidates lost exact tenant/subject partial ordered index: %+v", node)
		}
	}
	for _, child := range node.Plans {
		assertOrganizationSelectionSubjectOrderPlan(t, child)
	}
}

func assertOrganizationSelectionDisposalPointPlan(t *testing.T, node adminRevokePairQueryPlan, matched int) {
	t.Helper()
	if node.Relation == "organization_selections" && strings.Contains(node.NodeType, "Scan") {
		exactIndex := node.Index == "organization_selections_pkey" ||
			node.Index == "organization_selections_subject_order" && strings.Contains(node.IndexCondition, "user_id")
		if !exactIndex || node.ActualRows*node.ActualLoops != float64(matched) {
			t.Errorf("selection disposal lost exact indexed work or matched the wrong scope: %+v; want matched=%d", node, matched)
		}
	}
	for _, child := range node.Plans {
		assertOrganizationSelectionDisposalPointPlan(t, child, matched)
	}
}
