//go:build integration

package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// This witness measures the three new compile-time first_password.go statements
// and the existing credential_admission.go successor SHARE query. Ordinary
// execution uses the real Work encoder; EXPLAIN uses those same explicit OIDs,
// formats and encoded values, not the driver's inferred parameter convention.
// The coordinator transaction tests separately prove authorization/atomicity.
func TestFirstPasswordQueryPlansPostgres(t *testing.T) {
	ctx, pool, _ := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version)
 SELECT CASE WHEN n%100=0 THEN 'sparse' ELSE 'dense' END,'user-'||n::text,'active',101,7,11,13 FROM generate_series(1,20000) n;
 INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT u.tenant_id,u.user_id,'passkey-'||n::text,2,'passkey',1,true
 FROM identity.users u CROSS JOIN generate_series(1,3) n;
 INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT 'sparse','user-20000','extra-passkey-'||n::text,2,'passkey',1,true FROM generate_series(1,500) n;
 INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES('dense','user-1','password',1,'identity/password',1,true),('dense','user-3','retired-password',1,'identity/password',9,false);
 ANALYZE identity.users; ANALYZE identity.credential_references`); err != nil {
		t.Fatal("populate skewed first-password query corpus", err)
	}
	var engine, indexes, columns string
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT string_agg(indexdef,'; ' ORDER BY tablename,indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename IN ('users','credential_references')),
	 (SELECT string_agg(table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),'; ' ORDER BY table_name,ordinal_position) FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('users','credential_references'))`).Scan(&engine, &indexes, &columns); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL=%s; indexes=%s; columns=%s; users=20000 (19800 dense,200 sparse), references=60502; one sparse user has 503 passkeys; live and retired password predecessors retained", engine, indexes, columns)
	t.Log("New statements have no predecessor baseline. One warmup and three warm client/engine samples per native binding case; every sample rolls back. These are incremental statements; transaction tests separately establish ordering and atomicity. This synthetic scale exercises tenant and per-user skew, not production distribution, cold cache, concurrent load or durable commit. Full coordinator behavior and original OTP/session authority are separate proofs.")
	queries := []struct {
		name, sql string
		arity     int
		insert    bool
	}{
		{"user-update-lock", `SELECT status,authority_version::text,identifier_version::text,credential_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, 2, false},
		{"any-password-or-target", `SELECT EXISTS(SELECT 1 FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND (kind=1 OR credential_id=$3))`, 3, false},
		{"initial-reference", `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,$3,1,'identity/password',1,true) ON CONFLICT(tenant_id,user_id,credential_id) DO NOTHING`, 3, true},
		{"successor-share-lock", `SELECT u.tenant_id,u.user_id,u.status,u.version::text,u.credential_version::text,c.credential_id,c.kind,c.owner,c.version::text,c.enabled,c.expires_at,u.authority_version::text,u.identifier_version::text
 FROM identity.users u JOIN identity.credential_references c ON c.tenant_id=u.tenant_id AND c.user_id=u.user_id
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND c.credential_id=$3 FOR SHARE OF u,c`, 3, false},
	}
	cases := []struct {
		name, tenant, user, credential string
		missing, conflict              bool
	}{
		{"dense-passwordless", "dense", "user-2", "initial-password", false, false},
		{"sparse-passwordless", "sparse", "user-100", "initial-password", false, false},
		{"dense-existing", "dense", "user-1", "password", false, true},
		{"retired-other-id", "dense", "user-3", "initial-password", false, false},
		{"high-user-fanout", "sparse", "user-20000", "initial-password", false, false},
		{"no-match", "missing-tenant", "missing-user", "initial-password", true, false},
	}
	for _, query := range queries {
		for _, tc := range cases {
			// A missing user cannot reach INSERT in the actual native operation;
			// measuring an FK error as a valid first creation would be misleading.
			if query.insert && tc.missing {
				continue
			}
			t.Run(query.name+"/"+tc.name, func(t *testing.T) {
				args := []any{tc.tenant, tc.user, tc.credential}[:query.arity]
				parameters, err := workParameters(query.sql, args)
				if err != nil {
					t.Fatal(err)
				}
				codecs := pgtype.NewMap()
				values, oids, formats, err := encodeWorkParameters(codecs, parameters)
				if err != nil {
					t.Fatal(err)
				}
				types := make([]string, len(args))
				for i, arg := range args {
					types[i] = fmt.Sprintf("%T", arg)
				}
				t.Logf("exact SQL=%s; native binding types=%v OIDs=%v formats=%v", query.sql, types, oids, formats)
				for sample := range 4 {
					func() {
						tx, err := pool.Raw().Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() {
							cleanup, done := context.WithTimeout(context.Background(), 2*time.Second)
							defer done()
							if err := tx.Rollback(cleanup); err != nil {
								t.Error("rollback first-password query sample", err)
							}
						}()
						if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='500ms'; SAVEPOINT sample`); err != nil {
							t.Fatal(err)
						}
						work := Work{state: &workState{ctx: ctx, tx: tx}}
						started := time.Now()
						count, err := work.Exec(ctx, query.sql, args...)
						elapsed := time.Since(started)
						want := int64(1)
						if query.name == "user-update-lock" && tc.missing || query.name == "successor-share-lock" && !tc.conflict || query.insert && tc.conflict {
							want = 0
						}
						if err != nil || count != want {
							t.Fatal("native query result differs from the measured case", count, want, err)
						}
						if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sample`); err != nil {
							t.Fatal(err)
						}
						rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query.sql, values, oids, formats, nil))
						var lines []string
						for rows.Next() {
							var line string
							if err := rows.Scan(&line); err != nil {
								rows.Close()
								t.Fatal(err)
							}
							lines = append(lines, line)
						}
						plan := strings.Join(lines, "\n")
						if err := rows.Err(); err != nil || strings.Contains(plan, "Seq Scan") {
							t.Fatal("first-password query lost its account-bounded access path", plan, err)
						}
						if !query.insert && (!strings.Contains(plan, "Index Cond:") || query.name != "any-password-or-target" && !strings.Contains(plan, "LockRows")) {
							t.Fatal("user/ref lock query lacks its indexed locking plan", plan)
						}
						if sample != 0 {
							t.Logf("sample=%d returned_or_changed=%d native_client=%s plan=%s", sample, count, elapsed, plan)
						}
					}()
				}
			})
		}
	}
	var users, references int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.credential_references)`).Scan(&users, &references); err != nil || users != 20000 || references != 60502 {
		t.Fatal("measured writes did not preserve the rollback corpus", users, references, err)
	}
}
