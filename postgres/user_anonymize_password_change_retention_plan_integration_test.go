//go:build integration

package postgres

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizePasswordChangeOutputRetentionOwnerQueryPlans(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	installUnlinkPreparationHistory(t, ctx, pool, MigrationSource{})
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n%100=0 THEN 'retention-sparse' ELSE 'retention-dense' END,
 'owner-'||n::text,'active',1 FROM generate_series(1,4000) n;
 INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES
 ('retention-dense','shared-owner','suspended',1),
 ('retention-sparse','shared-owner','active',1),
 ('retention-dense','banned-owner','banned',1),
 ('retention-sparse','foreign-only-owner','active',1);
 ANALYZE identity.users`); err != nil {
		t.Fatal("populate skewed native owner roots and cross-tenant controls", err)
	}
	var engine, columns, indexes string
	var total, dense, sparse int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),', ' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name='users'),
 (SELECT string_agg(indexdef,'; ' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename='users'),
 count(*),count(*) FILTER(WHERE tenant_id='retention-dense'),count(*) FILTER(WHERE tenant_id='retention-sparse')
 FROM identity.users`).Scan(&engine, &columns, &indexes, &total, &dense, &sparse); err != nil || total != 4004 || dense != 3962 || sparse != 42 {
		t.Fatal("unexpected representative active-owner corpus", total, dense, sparse, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s users=%d dense_tenant=%d sparse_tenant=%d; existing tenant/user PK and tenant/status/user index, no new index", engine, columns, indexes, total, dense, sparse)
	t.Log("New query, no predecessor: one incremental active-owner share lock after the command claim and before password-change output journal retention. Exact production SQL constant and two Go string bindings; native inferred textual OIDs and binary encodability checked. Named prepared custom/generic plans, one discarded warmup and three warm samples, plus separately timed actual prepared execution. Setup, pool acquisition and server-side literal quoting are excluded. Small synthetic tenant skew establishes bounded point access, not production-scale throughput, whole-operation cost, concurrency, cold-cache or durability.")

	for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
		for _, tc := range []struct {
			name, tenant, user string
			matched            bool
		}{
			{"dense-active", "retention-dense", "owner-1", true},
			{"sparse-active", "retention-sparse", "owner-100", true},
			{"suspended-with-active-other-tenant", "retention-dense", "shared-owner", false},
			{"same-user-active-other-tenant", "retention-sparse", "shared-owner", true},
			{"banned", "retention-dense", "banned-owner", false},
			{"missing-user", "retention-dense", "absent-owner", false},
			{"missing-owner-with-active-other-tenant", "retention-dense", "foreign-only-owner", false},
			{"missing-tenant", "retention-absent", "owner-1", false},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := rollbackPreparation(tx); err != nil {
						t.Error("rollback isolated active-owner query samples", err)
					}
				}()
				if _, err := tx.Exec(ctx, "SET LOCAL plan_cache_mode="+mode+`; SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
					t.Fatal(err)
				}
				const statementName = "password_change_output_active_owner"
				statement, err := tx.Conn().Prepare(ctx, statementName, lockActivePasswordChangeOutputUserSQL)
				if err != nil || len(statement.ParamOIDs) != 2 {
					t.Fatal("prepare exact production active-owner statement", err)
				}
				codecs := pgtype.NewMap()
				for i, arg := range []string{tc.tenant, tc.user} {
					if statement.ParamOIDs[i] != pgtype.TextOID {
						t.Fatal("native directory-ID equality inferred a non-text parameter", i, statement.ParamOIDs[i])
					}
					if _, err := codecs.Encode(statement.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
						t.Fatal("encode actual production string binding", i, err)
					}
				}
				// EXPLAIN EXECUTE observes the named statement's real cached plan.
				// PostgreSQL quotes the synthetic arguments; actual execution below
				// uses the two native Go string bindings, not interpolated SQL.
				var tenantLiteral, userLiteral string
				if err := tx.QueryRow(ctx, `SELECT quote_literal($1::text),quote_literal($2::text)`, tc.tenant, tc.user).Scan(&tenantLiteral, &userLiteral); err != nil {
					t.Fatal("quote synthetic EXPLAIN EXECUTE arguments", err)
				}
				explainSQL := "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE " + statementName + "(" + tenantLiteral + "," + userLiteral + ")"
				var genericBefore, customBefore int64
				if err := tx.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, statementName).Scan(&genericBefore, &customBefore); err != nil {
					t.Fatal("read prepared owner plan counters before samples", err)
				}
				for sample := range 4 {
					var raw []byte
					started := time.Now()
					if err := tx.QueryRow(ctx, explainSQL).Scan(&raw); err != nil {
						t.Fatal("measure named prepared active-owner plan", err)
					}
					explainElapsed := time.Since(started)
					var plans []struct {
						Plan      phonePreparationRootPlanNode
						Execution float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
						t.Fatal("decode active-owner plan", err)
					}
					assertPasswordChangeRetentionOwnerPointPlan(t, plans[0].Plan, tc.matched)
					var active int
					started = time.Now()
					err = tx.QueryRow(ctx, statementName, tc.tenant, tc.user).Scan(&active)
					queryElapsed := time.Since(started)
					if tc.matched {
						if err != nil || active != 1 {
							t.Fatal("active exact tenant/user owner was not retained", active, err)
						}
					} else if !errors.Is(err, pgx.ErrNoRows) {
						t.Fatal("inactive or absent exact owner was accepted", active, err)
					}
					if sample != 0 {
						t.Logf("sample=%d SQL=%s typed_bindings=[string string] native_OIDs=%v server_ms=%g client_explain=%s actual_prepared_client=%s plan=%s", sample, lockActivePasswordChangeOutputUserSQL, statement.ParamOIDs, plans[0].Execution, explainElapsed, queryElapsed, raw)
					}
				}
				var genericAfter, customAfter int64
				if err := tx.QueryRow(ctx, `SELECT generic_plans,custom_plans FROM pg_prepared_statements WHERE name=$1`, statementName).Scan(&genericAfter, &customAfter); err != nil {
					t.Fatal("read actual prepared owner plan counters", err)
				}
				generic, custom := genericAfter-genericBefore, customAfter-customBefore
				if mode == "force_generic_plan" && (generic != 8 || custom != 0) || mode == "force_custom_plan" && (custom != 8 || generic != 0) {
					t.Fatal("measured executions did not use the requested prepared-plan mode", generic, custom)
				}
				t.Logf("verified_named_prepared_executions generic=%d custom=%d; four EXPLAIN executions and four actual two-string bound executions", generic, custom)
			})
		}
	}
}

func assertPasswordChangeRetentionOwnerPointPlan(t *testing.T, root phonePreparationRootPlanNode, matched bool) {
	t.Helper()
	want := 0.0
	if matched {
		want = 1
	}
	if root.Node != "LockRows" || root.Rows != want || root.Loops != 1 || len(root.Plans) != 1 {
		t.Fatalf("active-owner query lost its single exact row-lock result: %+v", root)
	}
	lookup := root.Plans[0]
	indexed := lookup.Index == "users_pkey" || lookup.Index == "identity_users_status_order"
	keyed := strings.Contains(lookup.Condition, "tenant_id") && strings.Contains(lookup.Condition, "user_id") && !strings.Contains(lookup.Condition, " OR ")
	if lookup.Node != "Index Scan" || lookup.Relation != "users" || !indexed || !keyed || len(lookup.Plans) != 0 ||
		lookup.Rows != want || lookup.Loops != 1 || lookup.Rows+lookup.Removed+lookup.Rechecked > 1 ||
		lookup.Searches != nil && *lookup.Searches != 1 {
		t.Fatalf("active-owner query escaped one native tenant/user point lookup: %+v", lookup)
	}
}
