//go:build integration

package postgres

import (
	"bytes"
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

func TestAnonymizedSessionRotationSnapshotQueriesAtScale(t *testing.T) {
	ctx, pool, repo := anonymizedSessionPayloadDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	for _, source := range []migrations.Source{
		UserAnonymizeRotationDispositionMigrationSource{Schema: "session_store", Version: 187, ValidationVersion: 188},
		UserAnonymizeRotationSubjectMigrationSource{Schema: "session_store", Version: 189},
		UserAnonymizeRotationPredecessorMigrationSource{Schema: "session_store", Version: 190},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native rotation snapshot history", err)
		}
		for _, step := range steps {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native rotation snapshot history", err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES
 ('rotation-plan-a','dense','active',1),('rotation-plan-a','sparse','active',1),('rotation-plan-b','dense','active',1)`); err != nil {
		t.Fatal("seed synthetic rotation owners", err)
	}
	cascades := make([]string, 2)
	for i := range cascades {
		cascade, err := identity.NewCascadeID()
		if err != nil {
			t.Fatal(err)
		}
		seedDisposedUpdateRecoveryAdmission(t, ctx, pool, "rotation-plan-a", "dense", cascade)
		cascades[i] = string(cascade)
	}
	_, record := anonymousSessionMappingFixture(t)
	payload, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	// These are synthetic retained coordinator rows with the native committed
	// state shape. The measured SQL reads journal state, not receipt contents.
	if _, err := pool.Raw().Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),CASE WHEN g<=19800 THEN 'rotation-plan-a' ELSE 'rotation-plan-b' END,
 'identity.session.refresh',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,20000) g RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,
 heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,now(),now(),now(),now(),1,'committed',decode('01','hex'),now() FROM claims`); err != nil {
		t.Fatal("seed 20,000 retained committed rotation command parents", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_rotations
 (tenant_id,command_id,purpose,user_id,session_id,family_id,before_version,after_version,
 binding_digest,source_digest,successor_digest,intent_digest,source_record,successor_record,
 disposal_cascade_id,disposal_generation,source_family_version)
 SELECT CASE WHEN g<=19800 THEN 'rotation-plan-a' ELSE 'rotation-plan-b' END,
 decode(lpad(to_hex(g),32,'0'),'hex'),'identity.session.refresh',
 CASE WHEN g BETWEEN 19701 AND 19703 THEN 'sparse' ELSE 'dense' END,'rotation-session-'||g::text,'family',1,2,
 decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),
 CASE WHEN g<=15000 OR g BETWEEN 19704 AND 19800 THEN NULL ELSE $1::jsonb END,
 CASE WHEN g<=15000 OR g BETWEEN 19704 AND 19800 THEN NULL ELSE $1::jsonb||jsonb_build_object('Version',2) END,
 CASE WHEN g<=15000 OR g BETWEEN 19704 AND 19800 THEN CASE WHEN g%2=1 THEN $2::text ELSE $3::text END END,
 CASE WHEN g<=15000 OR g BETWEEN 19704 AND 19800 THEN 1 END,
 CASE WHEN g<=15000 OR g BETWEEN 19704 AND 19800 THEN 4 END
 FROM generate_series(1,20000) g`, pgx.QueryExecModeExec, string(payload), cascades[0], cascades[1]); err != nil {
		t.Fatal("seed native-width skewed intact and disposed rotation corpus", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.token_claims(tenant_id,digest_version,digest,session_id,retired)
 SELECT tenant_id,1,decode(lpad(to_hex(g),64,'0'),'hex'),session_id,true
 FROM session_store.session_rotations x JOIN generate_series(1,20000) g
 ON x.command_id=decode(lpad(to_hex(g),32,'0'),'hex')`); err != nil {
		t.Fatal("seed immutable retired digest claims for the same rotation corpus", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.retired_tokens
 (tenant_id,digest_version,digest,user_id,session_id,family_id,before_version,command_id,expires_at)
 SELECT x.tenant_id,k.digest_version,k.digest,x.user_id,x.session_id,x.family_id,x.before_version,x.command_id,'2099-01-02T00:00:00.000000000Z'
 FROM session_store.session_rotations x JOIN session_store.token_claims k USING(tenant_id,session_id)`); err != nil {
		t.Fatal("seed one retained predecessor per original rotation", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE session_store.session_rotations; ANALYZE session_store.retired_tokens;
 ANALYZE session_store.token_claims; ANALYZE identity.commands; ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var subjectIndexBytes, predecessorIndexBytes, allIndexBytes, heapBytes int64
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
  FROM information_schema.columns WHERE table_schema='session_store' AND table_name='session_rotations'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='session_store' AND tablename IN('session_rotations','retired_tokens')),
 pg_relation_size('session_store.session_rotations_subject_order'),
 pg_relation_size('session_store.retired_tokens_rotation_command'),
 pg_indexes_size('session_store.session_rotations')+pg_indexes_size('session_store.retired_tokens'),
 pg_relation_size('session_store.session_rotations')+pg_relation_size('session_store.retired_tokens')`).Scan(
		&engine, &columns, &indexes, &subjectIndexBytes, &predecessorIndexBytes, &allIndexBytes, &heapBytes); err != nil {
		t.Fatal("inspect real engine, native column types, installed indexes and storage", err)
	}
	assertCorpus := func(t *testing.T) {
		t.Helper()
		var total, dense, sparse, foreign, disposed, retired, claims int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*),
 count(*) FILTER(WHERE tenant_id='rotation-plan-a' AND user_id='dense' AND source_record IS NOT NULL),
 count(*) FILTER(WHERE tenant_id='rotation-plan-a' AND user_id='sparse' AND source_record IS NOT NULL),
 count(*) FILTER(WHERE tenant_id='rotation-plan-b' AND user_id='dense' AND source_record IS NOT NULL),
 count(*) FILTER(WHERE source_record IS NULL AND successor_record IS NULL),
 (SELECT count(*) FROM session_store.retired_tokens),(SELECT count(*) FROM session_store.token_claims)
 FROM session_store.session_rotations`).Scan(&total, &dense, &sparse, &foreign, &disposed, &retired, &claims); err != nil ||
			total != 20000 || dense != 4700 || sparse != 3 || foreign != 200 || disposed != 15097 || retired != 20000 || claims != 20000 {
			t.Fatal("synthetic rotation corpus or rollback changed", total, dense, sparse, foreign, disposed, retired, claims, err)
		}
	}
	assertCorpus(t)
	t.Logf("engine=%s; rotations=20000 dense_intact=4700 sparse_intact=3 foreign_intact=200 disposed=15097 retired_predecessors=20000; subject_index_bytes=%d predecessor_index_bytes=%d all_indexes_bytes=%d heap_bytes=%d; columns=%s; indexes:\n%s",
		engine, subjectIndexBytes, predecessorIndexBytes, allIndexBytes, heapBytes, columns, indexes)
	t.Log("Exact native SQL builders and binary Work parameter types; unforced planner, analyzed synthetic corpus, one discarded warmup and three warm EXPLAIN samples per case. New statements have no predecessor. Setup and verification excluded; client time includes EXPLAIN, encoding and transfer. Every candidate-lock and point-write sample rolls back; rolled-back writes leave synthetic dead tuples. This proves bounded SQL access, not complete cleaner/admission, receipt decoding, cold-cache, contention, commit/durability, churn-equilibrium, throughput or production-scale performance. Index bytes describe only this corpus.")

	measure := func(t *testing.T, query string, args []any, verify func(pgx.Tx, adminRevokePairQueryPlan)) {
		t.Helper()
		t.Logf("exact SQL=%s; synthetic values=%v", query, args)
		for sample := range 4 {
			func() {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := rollbackSessionPlanSample(tx); err != nil {
						t.Error("rollback rotation SQL sample", err)
					}
				}()
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...)
				if err != nil {
					t.Fatal("explain exact rotation statement", err)
				}
				var encoded []byte
				err = readSessionAdmission(rows, &encoded)
				rows.Close()
				elapsed := time.Since(started)
				var plans []struct {
					Plan          adminRevokePairQueryPlan
					PlanningTime  float64 `json:"Planning Time"`
					ExecutionTime float64 `json:"Execution Time"`
				}
				if err != nil || json.Unmarshal(encoded, &plans) != nil || len(plans) != 1 {
					t.Fatal("decode native rotation query plan", err)
				}
				plan := plans[0]
				verify(tx, plan.Plan)
				if sample > 0 {
					t.Logf("warm_sample=%d planning_ms=%g execution_ms=%g client_explain=%s returned=%g root_shared_hit=%g root_shared_read=%g root_dirtied=%g root_written=%g", sample,
						plan.PlanningTime, plan.ExecutionTime, elapsed, plan.Plan.ActualRows*plan.Plan.ActualLoops,
						plan.Plan.SharedHitBlocks, plan.Plan.SharedReadBlocks, plan.Plan.SharedDirtiedBlocks, plan.Plan.SharedWrittenBlocks)
				}
			}()
		}
	}
	commandKey := func(ordinal uint64) []byte {
		command := make([]byte, 16)
		binary.BigEndian.PutUint64(command[8:], ordinal)
		return command
	}
	candidateSQL := rotationSnapshotSweepCandidatesSQL("session_store")
	for _, test := range []struct {
		name, tenant, user     string
		limit, returned, first int
	}{
		{"dense-one", "rotation-plan-a", "dense", 1, 1, 15001},
		{"dense-cap", "rotation-plan-a", "dense", 32, 32, 15001},
		{"dense-lookahead", "rotation-plan-a", "dense", 33, 33, 15001},
		{"sparse-at-cap", "rotation-plan-a", "sparse", 3, 3, 19701},
		{"sparse-under-cap", "rotation-plan-a", "sparse", 33, 3, 19701},
		{"foreign-same-subject", "rotation-plan-b", "dense", 33, 33, 19801},
		{"missing-subject", "rotation-plan-a", "absent", 33, 0, 0},
		{"missing-tenant", "rotation-plan-missing", "dense", 33, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.user, int32(test.limit)}
			t.Log("candidate bindings=string/string/int32; binary OID25/OID25/OID23")
			measure(t, candidateSQL, args, func(tx pgx.Tx, plan adminRevokePairQueryPlan) {
				assertAccountSetWorkPointPlan(t, plan, "session_rotations", "user_id", test.limit)
				assertRotationSnapshotIndexPlan(t, plan, true)
				if plan.ActualRows*plan.ActualLoops != float64(test.returned) || plan.SharedHitBlocks+plan.SharedReadBlocks > 256 {
					t.Fatalf("candidate query exceeded bounded row/buffer work: %+v", plan)
				}
				rows, err := accountSetWorkPlanQuery(ctx, tx, candidateSQL, args...)
				if err != nil {
					t.Fatal("read exact bounded rotation candidates", err)
				}
				selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (sessionSnapshotCandidate, error) {
					var out sessionSnapshotCandidate
					err := row.Scan(&out.key, &out.session, &out.before, &out.after)
					return out, err
				})
				if err != nil || len(selected) != test.returned {
					t.Fatal("candidate cardinality changed", len(selected), test.returned, err)
				}
				for i, got := range selected {
					ordinal := test.first + i
					if !bytes.Equal(got.key, commandKey(uint64(ordinal))) || got.session != fmt.Sprintf("rotation-session-%d", ordinal) || got.before != "1" || got.after != "2" {
						t.Fatal("candidate order, scope or versions changed", i)
					}
				}
			})
		})
	}
	disposeSQL := rotationSnapshotSweepDisposeSQL("session_store")
	for _, test := range []struct {
		name, tenant, user string
		ordinal            uint64
		matched            int
	}{
		{"dispose-intact", "rotation-plan-a", "dense", 15001, 1},
		{"dispose-already-disposed", "rotation-plan-a", "dense", 1, 0},
		{"dispose-wrong-subject", "rotation-plan-a", "sparse", 15001, 0},
		{"dispose-missing-subject", "rotation-plan-a", "absent", 15001, 0},
		{"dispose-wrong-tenant", "rotation-plan-b", "dense", 15001, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			key := commandKey(test.ordinal)
			const retainedMetadata = `to_jsonb(x)-'source_record'-'successor_record'-'disposal_cascade_id'-'disposal_generation'-'source_family_version'`
			var original, metadata string
			if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(x)::text,(`+retainedMetadata+`)::text
 FROM session_store.session_rotations x WHERE tenant_id='rotation-plan-a' AND command_id=$1`, key).Scan(&original, &metadata); err != nil {
				t.Fatal("save exact synthetic disposal target", err)
			}
			args := []any{test.tenant, test.user, key, cascades[0], "1", "4"}
			t.Log("point-disposal bindings=string/string/[]byte/string/string/string; binary OID25/OID25/OID17/OID25/OID25/OID25")
			measure(t, disposeSQL, args, func(tx pgx.Tx, plan adminRevokePairQueryPlan) {
				assertAccountSetWorkPointPlan(t, plan, "session_rotations", "command_id", 1)
				assertRotationSnapshotIndexPlan(t, plan, false)
				assertRotationSnapshotMatchedPlan(t, plan, test.matched)
				if plan.SharedHitBlocks+plan.SharedReadBlocks > 128 {
					t.Fatalf("point disposal exceeded bounded buffer work: %+v", plan)
				}
				var valid bool
				var err error
				if test.matched == 1 {
					err = tx.QueryRow(ctx, `SELECT source_record IS NULL AND successor_record IS NULL
 AND disposal_cascade_id=$2 AND disposal_generation=1 AND source_family_version=4 AND (`+retainedMetadata+`)=$3::jsonb
 FROM session_store.session_rotations x WHERE tenant_id='rotation-plan-a' AND command_id=$1`, key, cascades[0], metadata).Scan(&valid)
				} else {
					err = tx.QueryRow(ctx, `SELECT to_jsonb(x)=$2::jsonb FROM session_store.session_rotations x
 WHERE tenant_id='rotation-plan-a' AND command_id=$1`, key, original).Scan(&valid)
				}
				if err != nil || !valid {
					t.Fatal("point disposal changed the wrong scope, retained metadata or snapshot pair", valid, err)
				}
				rows, err := accountSetWorkPlanQuery(ctx, tx, disposeSQL, args...)
				if err != nil {
					t.Fatal("repeat exact no-op disposal or scope miss", err)
				}
				for rows.Next() {
					t.Error("non-returning disposal unexpectedly returned a row")
				}
				rows.Close()
				if err := rows.Err(); err != nil || rows.CommandTag().RowsAffected() != 0 {
					t.Fatal("repeated disposal or scope miss changed rows", rows.CommandTag(), err)
				}
			})
			assertCorpus(t)
		})
	}
	markerSQL := repo.disposedRotationMarkerSQL()
	for _, test := range []struct {
		name, tenant, user, cascade string
		ordinal                     uint64
		matched                     int
	}{
		{"marker-first-cascade", "rotation-plan-a", "dense", cascades[0], 1, 1},
		{"marker-second-cascade", "rotation-plan-a", "dense", cascades[1], 2, 1},
		{"marker-intact", "rotation-plan-a", "dense", "", 15001, 0},
		{"marker-missing-key", "rotation-plan-a", "dense", "", 20001, 0},
		{"marker-wrong-subject", "rotation-plan-a", "sparse", "", 1, 0},
		{"marker-missing-subject", "rotation-plan-a", "absent", "", 1, 0},
		{"marker-wrong-tenant", "rotation-plan-b", "dense", "", 1, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, commandKey(test.ordinal), test.user}
			t.Log("marker bindings=string/[]byte/string; binary OID25/OID17/OID25")
			measure(t, markerSQL, args, func(tx pgx.Tx, plan adminRevokePairQueryPlan) {
				assertAccountSetWorkPointPlan(t, plan, "session_rotations", "command_id", 1)
				assertAccountSetWorkPointPlan(t, plan, "commands", "command_id", 1)
				assertRotationSnapshotIndexPlan(t, plan, false)
				if plan.ActualRows*plan.ActualLoops != float64(test.matched) || plan.SharedHitBlocks+plan.SharedReadBlocks > 64 {
					t.Fatalf("marker reader exceeded exact indexed row/buffer work: %+v", plan)
				}
				rows, err := accountSetWorkPlanQuery(ctx, tx, markerSQL, args...)
				if err != nil {
					t.Fatal("read exact disposed rotation marker", err)
				}
				selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([3]string, error) {
					var out [3]string
					err := row.Scan(&out[0], &out[1], &out[2])
					return out, err
				})
				if err != nil || len(selected) != test.matched || len(selected) == 1 && selected[0] != ([3]string{test.cascade, "1", "4"}) {
					t.Fatal("marker reader selected the wrong retained cascade or source family version", selected, err)
				}
			})
		})
	}
	for _, test := range []struct {
		name, tenant string
		ordinal      uint64
		matched      int
	}{
		{"predecessor-disposed", "rotation-plan-a", 1, 1},
		{"predecessor-intact", "rotation-plan-a", 15001, 1},
		{"predecessor-foreign-tenant", "rotation-plan-b", 19801, 1},
		{"predecessor-missing-key", "rotation-plan-a", 20001, 0},
		{"predecessor-wrong-tenant", "rotation-plan-b", 1, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, commandKey(test.ordinal)}
			t.Log("retained rotation bindings=string/[]byte; binary OID25/OID17")
			measure(t, repo.rotationSelect(), args, func(tx pgx.Tx, plan adminRevokePairQueryPlan) {
				assertAccountSetWorkPointPlan(t, plan, "session_rotations", "command_id", 1)
				assertAccountSetWorkPointPlan(t, plan, "retired_tokens", "command_id", 1)
				assertAccountSetWorkPointPlan(t, plan, "token_claims", "digest", 1)
				if plan.ActualRows*plan.ActualLoops != float64(test.matched) || plan.SharedHitBlocks+plan.SharedReadBlocks > 64 {
					t.Fatalf("retired predecessor join exceeded exact indexed row/buffer work: %+v", plan)
				}
				rows, err := accountSetWorkPlanQuery(ctx, tx, repo.rotationSelect(), args...)
				if err != nil {
					t.Fatal("read original retained rotation/predecessor projection", err)
				}
				selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (retainedRotationRow, error) {
					return readRotationRow(row)
				})
				if err != nil || len(selected) != test.matched {
					t.Fatal("retired predecessor join changed cardinality", len(selected), err)
				}
				if len(selected) == 1 {
					got := selected[0]
					digest := make([]byte, 32)
					binary.BigEndian.PutUint64(digest[24:], test.ordinal)
					if got.id != fmt.Sprintf("rotation-session-%d", test.ordinal) || got.retiredID != got.id || got.retiredUser != got.user || got.retiredFamily != got.family || got.retiredBefore != got.before || got.version != 1 || !bytes.Equal(got.digest, digest) || !got.retired || got.expiry != "2099-01-02T00:00:00.000000000Z" {
						t.Fatal("retained predecessor changed exact scope, digest, version, expiry or retired claim")
					}
				}
			})
		})
	}
	for _, locked := range []bool{false, true} {
		for _, test := range []struct {
			name, tenant string
			ordinal      uint64
			matched      int
			disposed     bool
		}{
			{"disposed", "rotation-plan-a", 1, 1, true},
			{"intact", "rotation-plan-a", 15001, 1, false},
			{"foreign-tenant", "rotation-plan-b", 19801, 1, false},
			{"missing-digest", "rotation-plan-a", 20001, 0, false},
			{"wrong-tenant", "rotation-plan-b", 1, 0, false},
		} {
			t.Run(fmt.Sprintf("replay-locked=%t/%s", locked, test.name), func(t *testing.T) {
				digest := make([]byte, 32)
				binary.BigEndian.PutUint64(digest[24:], test.ordinal)
				args := []any{test.tenant, int64(1), digest}
				query := repo.replayEvidenceSQL(locked)
				t.Log("replay bindings=string/int64/[]byte; binary OID25/OID20/OID17")
				measure(t, query, args, func(tx pgx.Tx, plan adminRevokePairQueryPlan) {
					assertAccountSetWorkPointPlan(t, plan, "retired_tokens", "digest", 1)
					assertAccountSetWorkPointPlan(t, plan, "session_rotations", "command_id", 1)
					assertAccountSetWorkPointPlan(t, plan, "token_claims", "digest", 1)
					assertRotationSnapshotIndexPlan(t, plan, false)
					if plan.ActualRows*plan.ActualLoops != float64(test.matched) || plan.SharedHitBlocks+plan.SharedReadBlocks > 64 {
						t.Fatalf("replay projection exceeded exact indexed row/buffer work: %+v", plan)
					}
					rows, err := accountSetWorkPlanQuery(ctx, tx, query, args...)
					if err != nil {
						t.Fatal("read exact retired replay projection", err)
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (retainedReplayRow, error) {
						return readReplayEvidenceRow(row)
					})
					if err != nil || len(selected) != test.matched {
						t.Fatal("retired replay projection changed cardinality", len(selected), err)
					}
					if len(selected) == 1 {
						got := selected[0]
						if got.user != "dense" || got.id != fmt.Sprintf("rotation-session-%d", test.ordinal) || got.family != "family" || got.before != "1" ||
							got.rotationUser != got.user || got.rotationID != got.id || got.rotationFamily != got.family || got.rotationBefore != got.before ||
							!bytes.Equal(got.command, commandKey(test.ordinal)) || !bytes.Equal(got.hash, bytes.Repeat([]byte{2}, 32)) ||
							!got.retired || got.expires != "2099-01-02T00:00:00.000000000Z" ||
							(got.record == nil) != test.disposed || got.successorAbsent != test.disposed {
							t.Fatal("retired replay projection changed exact scope, digest custody, expiry or SQL-NULL snapshot state")
						}
					}
				})
			})
		}
	}
	assertCorpus(t)
}

func assertRotationSnapshotIndexPlan(t *testing.T, node adminRevokePairQueryPlan, ordered bool) {
	t.Helper()
	if ordered && strings.Contains(node.NodeType, "Sort") {
		t.Error("ordered rotation LIMIT sorted retained history instead of walking its partial index")
	}
	if node.Relation == "session_rotations" && strings.Contains(node.NodeType, "Scan") {
		exactPartial := node.Index == "session_rotations_subject_order" && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "user_id")
		exactPoint := node.Index == "session_rotations_pkey" && strings.Contains(node.IndexCondition, "tenant_id") && strings.Contains(node.IndexCondition, "command_id")
		if ordered && !exactPartial || !ordered && !exactPartial && !exactPoint {
			t.Errorf("rotation statement lost its exact indexed access: %+v", node)
		}
	}
	for _, child := range node.Plans {
		assertRotationSnapshotIndexPlan(t, child, ordered)
	}
}

func assertRotationSnapshotMatchedPlan(t *testing.T, node adminRevokePairQueryPlan, matched int) {
	t.Helper()
	if node.Relation == "session_rotations" && strings.Contains(node.NodeType, "Scan") && node.ActualRows*node.ActualLoops != float64(matched) {
		t.Errorf("point disposal matched %g rows, want %d", node.ActualRows*node.ActualLoops, matched)
	}
	for _, child := range node.Plans {
		assertRotationSnapshotMatchedPlan(t, child, matched)
	}
}
