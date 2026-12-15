//go:build integration

package postgres

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPrivacyExportRequestStatePrimaryAndQueryPlan(t *testing.T) {
	ctx, pool, repository := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, privacyAdmissionSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN g<=49000 THEN 'tenant-dense' ELSE 'tenant-sparse' END,'user-'||g,'active',1 FROM generate_series(1,50000) g;
 ANALYZE identity.users`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(attname||' '||format_type(atttypid,atttypmod),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='identity.users'::regclass AND attnum>0 AND NOT attisdropped),
 (SELECT string_agg(pg_get_indexdef(indexrelid)||' valid='||indisvalid::text, E'\n') FROM pg_index WHERE indrelid='identity.users'::regclass)`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s synthetic_users=50000 dense_tenant=49000 sparse_tenant=1000 columns=%s indexes=%s", engine, columns, indexes)
	t.Logf("incremental SQL=%s; native bindings [string,string], original owner adds one exact primary lookup after existing native authentication/key resolution; normal planner, warm samples, no production/concurrency/cold-cache claim", privacyExportRequestStateSQL)
	for _, test := range []struct {
		name, tenant, user string
		rows               int
	}{
		{"dense tenant", "tenant-dense", "user-2", 1}, {"sparse tenant", "tenant-sparse", "user-49999", 1},
		{"absent subject", "tenant-dense", "missing", 0}, {"foreign tenant", "tenant-sparse", "user-2", 0},
		{"absent tenant", "missing", "user-2", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{test.tenant, test.user}
			for sample := 0; sample < 6; sample++ {
				started := time.Now()
				rows, err := pool.Raw().Query(ctx, privacyExportRequestStateSQL, args...)
				if err != nil {
					t.Fatal(err)
				}
				count := 0
				for rows.Next() {
					count++
				}
				rows.Close()
				if rows.Err() != nil || count != test.rows {
					t.Fatal("unexpected primary cardinality", count, rows.Err())
				}
				if sample > 0 {
					t.Logf("sample=%d returned=%d client_duration=%s binding_types=%T,%T", sample, count, time.Since(started), args[0], args[1])
				}
			}
			var plan string
			if err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+privacyExportRequestStateSQL, append([]any{pgx.QueryExecModeExec}, args...)...).Scan(&plan); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(plan, "Index Scan") || !strings.Contains(plan, "users_pkey") {
				t.Fatal("exact native key lost bounded index access", plan)
			}
			t.Logf("plan=%s", plan)
		})
	}
	got, err := repository.PrivacyExportRequestState(ctx, "tenant-dense", "user-2")
	if err != nil || got.IdentityVersion != 1 || got.AuthorityVersion != 1 || got.PrivacyEpoch != 1 {
		t.Fatal("native reader did not observe actual primary", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=4,privacy_epoch=7 WHERE tenant_id='tenant-dense' AND user_id='user-2'`); err != nil {
		t.Fatal(err)
	}
	got, err = repository.PrivacyExportRequestState(ctx, "tenant-dense", "user-2")
	if err != nil || got.IdentityVersion != 4 || got.PrivacyEpoch != 7 {
		t.Fatal("native reader reused stale versions", err)
	}
}
