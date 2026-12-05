//go:build integration

package postgres

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestDisposedUpdateMarkerReaderAtScale(t *testing.T) {
	ctx, pool, repo := anonymizedSessionPayloadDatabase(t)
	installDisposedUpdateRecoveryHistory(t, ctx, pool)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('update-plan','subject','active',1)`); err != nil {
		t.Fatal(err)
	}
	cascades := make([]string, 2)
	for i := range cascades {
		cascade, err := identity.NewCascadeID()
		if err != nil {
			t.Fatal(err)
		}
		seedDisposedUpdateRecoveryAdmission(t, ctx, pool, "update-plan", "subject", cascade)
		cascades[i] = string(cascade)
	}
	if _, err := pool.Raw().Exec(ctx, `WITH claims AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(lpad(to_hex(g),32,'0'),'hex'),'update-plan','identity.session.update',decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM generate_series(1,12000) g RETURNING command_id,tenant_id,purpose)
 INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claims`); err != nil {
		t.Fatal("seed 12000 native update command parents", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_updates
 (tenant_id,command_id,purpose,user_id,session_id,family_id,before_version,after_version,
 binding_digest,source_digest,successor_digest,label_digest,intent_digest,source_record,successor_record,disposal_cascade_id,disposal_generation)
 SELECT 'update-plan',decode(lpad(to_hex(g),32,'0'),'hex'),'identity.session.update','subject','session-'||g::text,'family',1,2,
 decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),
 decode(repeat('05',32),'hex'),NULL,NULL,CASE WHEN g%2=1 THEN $1 ELSE $2 END,1 FROM generate_series(1,12000) g`, cascades[0], cascades[1]); err != nil {
		t.Fatal("seed paired-disposal markers across two admitted cascades", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE session_store.session_updates; ANALYZE identity.commands; ANALYZE identity.user_anonymize_cascades; ANALYZE identity.user_anonymize_consumers`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='session_store' AND table_name='session_updates'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='session_store' AND tablename='session_updates')`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal(err)
	}
	query := repo.disposedUpdateMarkerSQL()
	t.Logf("engine=%s columns=%s indexes=%s; exact SQL=%s; 12000 updates, one tenant/subject, two cascades of 6000; native string/[]byte/string bindings, binary OID25/OID17/OID25", engine, columns, indexes, query)
	t.Log("One discarded warmup and three warm EXPLAIN samples per case; unforced planner. Reader only, no predecessor; excludes setup, recovery orchestration, cold cache, contention, commit and production-scale claims. Tiny cascade/consumer scans are allowed; retained update history must use its exact primary key.")
	for _, tc := range []struct {
		name, tenant, user, cascade string
		key                         byte
		matched                     float64
	}{
		{"exact-key", "update-plan", "subject", cascades[0], 1, 1},
		{"other-selected-cascade", "update-plan", "subject", cascades[1], 2, 1},
		{"missing-key", "update-plan", "subject", "", 0, 0},
		{"wrong-subject", "update-plan", "other", "", 1, 0},
		{"wrong-tenant", "other", "subject", "", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := make([]byte, 16)
			key[15] = tc.key
			args := []any{tc.tenant, key, tc.user}
			for sample := range 4 {
				func() {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := rollbackSessionPlanSample(tx); err != nil {
							t.Error(err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'`); err != nil {
						t.Fatal(err)
					}
					started := time.Now()
					rows, err := accountSetWorkPlanQuery(ctx, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...)
					if err != nil {
						t.Fatal(err)
					}
					var raw []byte
					err = readSessionAdmission(rows, &raw)
					rows.Close()
					elapsed := time.Since(started)
					var plans []struct {
						Plan          adminRevokePairQueryPlan
						ExecutionTime float64 `json:"Execution Time"`
					}
					if err != nil || json.Unmarshal(raw, &plans) != nil || len(plans) != 1 {
						t.Fatal("decode native reader plan", err)
					}
					plan := plans[0].Plan
					assertAccountSetWorkPointPlan(t, plan, "session_updates", "command_id", 1)
					if plan.ActualRows*plan.ActualLoops != tc.matched || plan.SharedHitBlocks+plan.SharedReadBlocks > 64 || !strings.Contains(string(raw), "session_updates_pkey") {
						t.Fatalf("reader exceeded exact point lookup: %s", raw)
					}
					rows, err = accountSetWorkPlanQuery(ctx, tx, query, args...)
					if err != nil {
						t.Fatal(err)
					}
					selected, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([2]string, error) {
						var marker [2]string
						err := row.Scan(&marker[0], &marker[1])
						return marker, err
					})
					if err != nil || len(selected) != int(tc.matched) || (len(selected) == 1 && selected[0] != [2]string{tc.cascade, "1"}) {
						t.Fatal("reader selected the wrong disposal marker", selected, err)
					}
					if sample > 0 {
						t.Logf("warm_sample=%d server_ms=%g client_explain=%s returned=%g root_shared_hit=%g root_shared_read=%g", sample, plans[0].ExecutionTime, elapsed, plan.ActualRows, plan.SharedHitBlocks, plan.SharedReadBlocks)
					}
				}()
			}
		})
	}
}
