//go:build integration

package postgres

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestLastLoginMethodRecordPointQueryAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	source := LastLoginMethodMigrationSource{Schema: "session_store", Version: 160, ValidationVersion: 161}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal(err)
	}
	// Retain the native domains, parent FK and primary index in a skewed toy
	// deployment. Every fifth user opted out; no row was allocated for them.
	if _, err := pool.Raw().Exec(ctx, `WITH subjects AS (
 SELECT CASE WHEN g <= 11800 THEN 'plan-dense' ELSE 'plan-sparse' END AS tenant,
        'plan-user-' || g::text AS subject
 FROM generate_series(1,12000) g
), parents AS (
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant,subject,'active',1 FROM subjects RETURNING tenant_id,user_id
)
INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at)
SELECT tenant_id,user_id,'display','notice-v1','2026-01-01T10:00:00.000000000Z'
FROM parents WHERE right(user_id,1) NOT IN ('0','5');
ANALYZE session_store.last_login_methods`); err != nil {
		t.Fatal("populate isolated last method corpus", err)
	}
	for _, tc := range []struct {
		name, tenant, user, notice, observedAt string
		written                                float64
	}{
		{"dense-consent", "plan-dense", "plan-user-1", "notice-v1", "2026-01-02T10:00:00.000000123Z", 1},
		{"sparse-consent", "plan-sparse", "plan-user-11901", "notice-v1", "2026-01-02T10:00:00.000000123Z", 1},
		{"opted-out", "plan-dense", "plan-user-5", "notice-v1", "2026-01-02T10:00:00.000000123Z", 0},
		{"different-notice", "plan-dense", "plan-user-1", "notice-v2", "2026-01-02T10:00:00.000000123Z", 0},
		{"proof-predates-consent", "plan-dense", "plan-user-1", "notice-v1", "2025-12-31T10:00:00.000000123Z", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []any{tc.tenant, tc.user, "display", tc.notice, "password", tc.observedAt, "2026-01-03T10:00:00.000000123Z"}
			var slowest time.Duration
			var blocks, maximumServer float64
			for range 5 {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				query := "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + lastLoginMethodRecordSQL(`"session_store"`)
				// Use the existing test equivalent of Work's all-text OID 25
				// binary extended binding, not inferred domain parameters.
				rows, err := ssoRecoveryUseWorkTextQuery(ctx, tx, query, args...)
				var raw []byte
				if err == nil {
					err = readSessionAdmission(rows, &raw)
					rows.Close()
				}
				slowest = max(slowest, time.Since(started))
				if rollbackErr := tx.Rollback(ctx); err != nil || rollbackErr != nil {
					t.Fatalf("measure exact consent-gated update: %v; rollback: %v", err, rollbackErr)
				}
				var plans []struct {
					Plan          adminRevokePairQueryPlan
					ExecutionTime float64 `json:"Execution Time"`
				}
				if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || len(plans[0].Plan.Plans) != 1 {
					t.Fatal("invalid single-row update plan", err)
				}
				root := plans[0].Plan
				inspectAdminRevokeAllQueryPlan(t, root, "last_login_methods", 1)
				scan := root.Plans[0]
				if scan.Index != "last_login_methods_pkey" || !strings.Contains(scan.IndexCondition, "user_id") || !strings.Contains(scan.IndexCondition, "namespace") || scan.ActualRows != tc.written {
					t.Fatal("update did not use the exact tenant/user/namespace point lookup or wrong consent matched", scan.Index, scan.ActualRows)
				}
				blocks = max(blocks, root.SharedHitBlocks+root.SharedReadBlocks)
				maximumServer = max(maximumServer, plans[0].ExecutionTime)
			}
			t.Logf("samples=5 rows=9600 matched=%g max shared blocks=%g max server=%.3fms max explain round trip=%s", tc.written, blocks, maximumServer, slowest)
		})
	}
}
