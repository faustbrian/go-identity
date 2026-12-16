//go:build integration

package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestPrivacyIdentityUsernameExportQueriesAtScale(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	privacyUsernameExportInstall(t, ctx, pool)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=16000 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,'user-'||n::text,'active',1
 FROM generate_series(1,20000) n;
 INSERT INTO identity.lifecycle_positions(tenant_id,user_id,position) SELECT tenant_id,user_id,1 FROM identity.users;
 INSERT INTO identity.user_profiles(tenant_id,user_id,name,image)
 SELECT tenant_id,user_id,'Name '||user_id,'' FROM identity.users WHERE substring(user_id FROM 6)::integer%2=0;
 INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version,normalization_profile,normalization_version)
 SELECT tenant_id,user_id,kind||'-'||user_id,kind,kind||'-value-'||user_id,1,1,1,
 CASE WHEN kind='username' THEN 'identity.username.latin-v1' ELSE '' END,CASE WHEN kind='username' THEN 1 ELSE 0 END
 FROM identity.users CROSS JOIN (VALUES('email'),('username')) kinds(kind)
 WHERE user_id NOT IN ('user-1','user-4','user-5') AND (user_id<>'user-3' OR kind='email');
 INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version)
 SELECT 'tenant-hot','user-'||u::text,'dense-'||u::text||'-'||lpad(n::text,3,'0'),
 CASE WHEN n=1 THEN 'username' ELSE 'email' END,'dense-'||u::text||'-'||n::text,1,1,1
 FROM (VALUES(1),(4)) subjects(u) CROSS JOIN generate_series(1,129) n WHERE u=1 OR n<=128;
 ANALYZE identity.users; ANALYZE identity.identifiers; ANALYZE identity.lifecycle_positions; ANALYZE identity.user_profiles;`); err != nil {
		t.Fatal("seed analyzed multi-tenant native corpus", err)
	}
	var engine, columns, indexes string
	var users, identifiers, hot, tenants int
	if err := pool.Raw().QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity' AND table_name='identifiers'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename='identifiers'),
 (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.identifiers),
 (SELECT count(*) FROM identity.users WHERE tenant_id='tenant-hot'),(SELECT count(DISTINCT tenant_id) FROM identity.users)`).Scan(&engine, &columns, &indexes, &users, &identifiers, &hot, &tenants); err != nil || users != 20000 || identifiers != 40250 || hot != 16000 || tenants != 9 {
		t.Fatal("native scale/distribution differs from declared fixture", users, identifiers, hot, tenants, err)
	}
	t.Logf("engine=%s users=%d identifiers=%d hot-tenant-users=%d tenants=%d; columns:\n%s\nindexes:\n%s", engine, users, identifiers, hot, tenants, columns, indexes)
	t.Log("New query has no predecessor: incremental cost is one bounded complete-partition query in addition to the unchanged frontier and profile PK reads. Measure both this query and all three sequential contributor reads. Exact native Work OID/binary parameters, normal unforced planner, one discarded warmup and three warm client samples include transfer/decoding; exclude transaction setup, admission/allocation, encryption, EXPLAIN and rollback. These synthetic scale measurements are not cold-cache, lock-contention, production latency or native-cohort qualification.")
	for _, target := range []struct {
		name, tenant, user string
		rows, usernames    int
	}{
		{"over-cap-sentinel", "tenant-hot", "user-1", 129, 1},
		{"exact-bound", "tenant-hot", "user-4", 128, 1},
		{"hot-sparse", "tenant-hot", "user-2", 2, 1},
		{"cold-sparse", "tenant-1", "user-16001", 2, 1},
		{"contact-only", "tenant-hot", "user-3", 1, 0},
		{"empty", "tenant-hot", "user-5", 0, 0},
		{"wrong-tenant", "tenant-1", "user-1", 0, 0},
		{"missing", "tenant-hot", "user-absent", 0, 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			args := []any{target.tenant, target.user, int32(129)}
			parameters, err := workParameters(privacyIdentityUsernameProjectionSQL, args)
			if err != nil {
				t.Fatal(err)
			}
			codecs := pgtype.NewMap()
			values, oids, formats, err := encodeWorkParameters(codecs, parameters)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("exact SQL=%s; synthetic args=%v; native types=string,string,int32 OIDs=%v formats=%v", privacyIdentityUsernameProjectionSQL, args, oids, formats)
			tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if err := tx.Rollback(cleanup); err != nil {
					t.Error(err)
				}
			}()
			if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal(err)
			}
			native := tx.Conn().PgConn()
			var samples []time.Duration
			var operationSamples []time.Duration
			for sample := 0; sample <= 3; sample++ {
				operationStarted := time.Now()
				for _, unchanged := range []string{privacyIdentifierFrontierSQL, privacyIdentityProjectionSQL} {
					parameters, err := workParameters(unchanged, args[:2])
					if err != nil {
						t.Fatal(err)
					}
					values, oids, formats, err := encodeWorkParameters(codecs, parameters)
					if err != nil {
						t.Fatal(err)
					}
					rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, unchanged, values, oids, formats, nil))
					count := 0
					for rows.Next() {
						if unchanged == privacyIdentifierFrontierSQL {
							var position string
							if err := rows.Scan(&position); err != nil || position != "1" {
								t.Fatal("combined operation lost actual subject frontier", err)
							}
						} else {
							var id, status string
							var name *string
							if err := rows.Scan(&id, &status, &name); err != nil || id != target.user || status != "active" {
								t.Fatal("combined operation lost scoped canonical profile", err)
							}
						}
						count++
					}
					rowErr := rows.Err()
					rows.Close()
					want := 1
					if target.name == "wrong-tenant" || target.name == "missing" {
						want = 0
					}
					if rowErr != nil || count != want {
						t.Fatal("combined operation returned a different subject partition", count, rowErr)
					}
				}
				started := time.Now()
				rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, privacyIdentityUsernameProjectionSQL, values, oids, formats, nil))
				count, usernames := 0, 0
				for rows.Next() {
					var user, kind, id, canonical, display string
					var verified, primary bool
					var at *time.Time
					var version, profile, revision, verificationVersion *string
					var state *int64
					var observedAt time.Time
					if err := rows.Scan(&user, &kind, &id, &canonical, &display, &verified, &primary, &at, &version, &profile, &revision, &state, &verificationVersion, &observedAt); err != nil || user != target.user || observedAt.IsZero() {
						rows.Close()
						t.Fatal("query changed subject or native scalar types", err)
					}
					if kind == "username" {
						usernames++
						if id == "" || canonical == "" {
							t.Fatal("username projection lost required current values")
						}
					} else if id != "" || canonical != "" || display != "" || verified || primary || at != nil || version != nil || profile != nil || revision != nil || state != nil || verificationVersion != nil {
						rows.Close()
						t.Fatal("counting the complete partition transferred a contact value")
					}
					count++
				}
				rowErr := rows.Err()
				rows.Close()
				elapsed := time.Since(started)
				if rowErr != nil || count != target.rows || usernames != target.usernames {
					t.Fatal("scoped complete partition or CASE redaction differs", count, usernames, rowErr)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
					operationSamples = append(operationSamples, time.Since(operationStarted))
				}
			}
			t.Logf("returned=%d new-query warm client samples=%v; three sequential contributor reads=%v", target.rows, samples, operationSamples)
			rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+privacyIdentityUsernameProjectionSQL, values, oids, formats, nil))
			lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			plan := strings.Join(lines, "\n")
			// The normal planner may prefer a scoped bitmap and a small sort
			// for these complete 128/129-row partitions. That measured choice
			// is not a missing index or an unordered portable result.
			if !strings.Contains(plan, "identifiers_pkey") || !strings.Contains(plan, "Index Cond:") || !strings.Contains(plan, "tenant_id") || !strings.Contains(plan, "user_id") || strings.Contains(plan, "Seq Scan") {
				t.Fatal("new projection lost scoped subject-PK access", plan)
			}
			t.Logf("instrumented server execution, examined/filter work and buffers:\n%s", plan)
		})
	}
}
