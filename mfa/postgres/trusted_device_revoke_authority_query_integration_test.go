//go:build integration

package mfapostgres

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestTrustedDeviceRevokeReadAuthorityBoundedQueryPostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	tx := beginTrustedDeviceRevokeStoreTx(t, f)
	if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
		t.Fatal(err)
	}
	const load = `INSERT INTO identity.users(tenant_id,user_id,status,version)
SELECT CASE WHEN n<=9000 THEN 'tenant-a' ELSE 'tenant-b' END,
 'authority-query-owner-'||CASE WHEN n<=9000 THEN n ELSE n-9000 END,
 CASE WHEN n%10=0 THEN 'suspended' ELSE 'active' END,1
FROM generate_series(1,12000) n;
INSERT INTO identity_mfa.trusted_device_revocation_authorities(tenant_id,user_id,version)
SELECT CASE WHEN n<=9000 THEN 'tenant-a' ELSE 'tenant-b' END,
 'authority-query-owner-'||CASE WHEN n<=9000 THEN n ELSE n-9000 END,n+10
FROM generate_series(1,12000) n WHERE n%3<>0;
ANALYZE identity.users;
ANALYZE identity_mfa.trusted_device_revocation_authorities;`
	if _, err := tx.Exec(f.ctx, load); err != nil {
		t.Fatal("populate rollback-contained admission authority workload", err)
	}
	var engine, columns, indexes string
	var users, denseTenant, inactive, authorities int
	if err := tx.QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||':'||COALESCE(domain_name,udt_name),',' ORDER BY table_schema,table_name,ordinal_position)
  FROM information_schema.columns WHERE (table_schema='identity' AND table_name='users') OR (table_schema='identity_mfa' AND table_name='trusted_device_revocation_authorities')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY schemaname,indexname) FROM pg_indexes
  WHERE (schemaname='identity' AND tablename='users') OR (schemaname='identity_mfa' AND tablename='trusted_device_revocation_authorities')),
 (SELECT count(*) FROM identity.users WHERE user_id LIKE 'authority-query-owner-%'),
 (SELECT count(*) FROM identity.users WHERE tenant_id='tenant-a' AND user_id LIKE 'authority-query-owner-%'),
 (SELECT count(*) FROM identity.users WHERE status='suspended' AND user_id LIKE 'authority-query-owner-%'),
 (SELECT count(*) FROM identity_mfa.trusted_device_revocation_authorities)`).Scan(&engine, &columns, &indexes, &users, &denseTenant, &inactive, &authorities); err != nil || users != 12000 || denseTenant != 9000 || inactive != 1200 || authorities != 8000 {
		t.Fatal("unexpected admission authority query distribution", err, users, denseTenant, inactive, authorities)
	}
	description, err := tx.Conn().Prepare(f.ctx, "", trustedDeviceRevokeReadAuthoritySQL)
	if err != nil {
		t.Fatal("describe unchanged admission SQL with inferred production parameter types", err)
	}
	t.Logf("engine=%s; synthetic added users=%d (selected tenant=%d, suspended=%d), authorities=%d; columns=%s; indexes:\n%s", engine, users, denseTenant, inactive, authorities, columns, indexes)
	t.Logf("actual SQL=%s; production pgx QueryRow bindings=string,string; described parameter OIDs=%v; execution mode=%v", trustedDeviceRevokeReadAuthoritySQL, description.ParamOIDs, tx.Conn().Config().DefaultQueryExecMode)
	t.Log("new admission adds one exact read; measurements isolate that incremental statement, not primary/proof validation or the whole revoke; setup, connection acquisition, commit, cold-cache and concurrent-load effects are excluded; exact owner keys admit at most one result, so pagination and dense result-set cases are inapplicable")

	for _, target := range []struct {
		name, tenant, user, version string
		present                     bool
	}{
		{"active-dense-tenant", "tenant-a", "authority-query-owner-1", "11", true},
		{"adjacent-owner", "tenant-a", "authority-query-owner-2", "12", true},
		{"same-owner-other-tenant", "tenant-b", "authority-query-owner-1", "9011", true},
		{"active-absent-authority", "tenant-a", "authority-query-owner-3", "0", true},
		{"inactive-with-authority", "tenant-a", "authority-query-owner-10", "", false},
		{"absent-owner", "tenant-a", "authority-query-absent", "", false},
		{"absent-tenant", "authority-query-absent", "authority-query-owner-1", "", false},
	} {
		t.Run(target.name, func(t *testing.T) {
			// Admission calls pgx directly with strings; the Work scalar binary
			// encoder would prove a different driver binding boundary.
			args := []any{target.tenant, target.user}
			var samples [4]time.Duration
			var previous time.Time
			for sample := range samples {
				var version string
				var now time.Time
				started := time.Now()
				err := tx.QueryRow(f.ctx, trustedDeviceRevokeReadAuthoritySQL, args...).Scan(&version, &now)
				samples[sample] = time.Since(started)
				if !target.present {
					if !errors.Is(err, pgx.ErrNoRows) {
						t.Fatal("inactive or absent owner admitted an authority result", err)
					}
					continue
				}
				if err != nil || version != target.version || !trustedDeviceIssueTime(now) || now.Before(previous) {
					t.Fatal("admission read changed exact scoped authority or valid database time", err)
				}
				previous = now
			}
			t.Logf("first observed client=%s; three warm client samples=%v; first observed is after population, not a cold-cache claim", samples[0], samples[1:])

			var wire []byte
			if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+trustedDeviceRevokeReadAuthoritySQL, args...).Scan(&wire); err != nil {
				t.Fatal("explain unchanged admission query with production string bindings", err)
			}
			var plan []struct{ Plan trustedDeviceRevokePlanNode }
			if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 {
				t.Fatal("decode admission authority plan", err)
			}
			wantRows := float64(0)
			if target.present {
				wantRows = 1
			}
			if plan[0].Plan.Rows != wantRows {
				t.Fatal("plan returned count differs from exact admission result", plan[0].Plan.Rows, wantRows)
			}
			t.Logf("instrumented plan (per-loop rows/filters, loops, buffers, index names and planning/execution ms): %s", wire)
			inspectTrustedDeviceRevokeAuthorityPlan(t, plan[0].Plan)
		})
	}
}

func inspectTrustedDeviceRevokeAuthorityPlan(t *testing.T, node trustedDeviceRevokePlanNode) {
	t.Helper()
	if node.Relation != "" || node.Type == "Bitmap Index Scan" {
		examined := (node.Rows + node.RemovedFilter + node.RemovedRecheck) * node.Loops
		if examined > 1 {
			t.Errorf("admission point lookup examined neighboring tuples: relation=%s access=%s examined=%g", node.Relation, node.Type, examined)
		}
	}
	for _, child := range node.Plans {
		inspectTrustedDeviceRevokeAuthorityPlan(t, child)
	}
}
