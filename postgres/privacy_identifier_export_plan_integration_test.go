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

func TestPrivacyIdentifierExportQueriesAtScale(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	history, err := (LifecyclePositionMigrationSource{Base: MigrationSource{}, Version: 10}).Load(ctx)
	if err != nil {
		t.Fatal("load actual identifier and lifecycle migration history", err)
	}
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal("reserve isolated native runner", err)
	}
	defer conn.Release()
	for _, migration := range history {
		if _, err := conn.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("apply actual migration", migration.Name(), err)
		}
	}
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=16000 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'user-'||n::text,'active',1 FROM generate_series(1,20000) n;
INSERT INTO identity.lifecycle_positions(tenant_id,user_id,position)
 SELECT tenant_id,user_id,1 FROM identity.users WHERE user_id<>'user-20000';
INSERT INTO identity.user_profiles(tenant_id,user_id,name,image)
 SELECT tenant_id,user_id,'Portable '||user_id,'https://profile.example.test/icon?fixture=excluded'
 FROM identity.users WHERE substring(user_id FROM 6)::integer%2=0;
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version)
 SELECT tenant_id,user_id,kind||'-'||user_id,kind,
 CASE WHEN kind='email' THEN user_id||'@example.test' ELSE '+358'||substring(user_id FROM 6) END,
 1,1,1 FROM identity.users CROSS JOIN (VALUES('email'),('phone')) kinds(kind)
 WHERE user_id NOT IN ('user-1','user-3','user-4');
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version)
 SELECT 'tenant-hot','user-1','dense-'||lpad(n::text,3,'0'),
 CASE WHEN n%2=1 THEN 'email' ELSE 'phone' END,
 CASE WHEN n%2=1 THEN 'dense-'||n::text||'@example.test' ELSE '+359'||n::text END,
 1,1,1 FROM generate_series(1,128) n;
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version)
 VALUES('tenant-hot','user-3','username-only','username','synthetic-username',1,1,1);
ANALYZE identity.users; ANALYZE identity.user_profiles; ANALYZE identity.lifecycle_positions; ANALYZE identity.identifiers;`
	if _, err := conn.Exec(ctx, cohort); err != nil {
		t.Fatal("seed analyzed multi-tenant identifier corpus", err)
	}
	var engine, columns, indexes string
	var users, usersWithProfiles, identifiers, positions, hot, tenants, dense int
	if err := conn.QueryRow(ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),E'\n' ORDER BY table_name,ordinal_position)
  FROM information_schema.columns WHERE table_schema='identity' AND table_name IN ('identifiers','lifecycle_positions','users','user_profiles')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
  WHERE schemaname='identity' AND tablename IN ('identifiers','lifecycle_positions','users','user_profiles')),
 (SELECT count(*) FROM identity.users),(SELECT count(*) FROM identity.user_profiles),(SELECT count(*) FROM identity.identifiers),
 (SELECT count(*) FROM identity.lifecycle_positions),
 (SELECT count(*) FROM identity.users WHERE tenant_id='tenant-hot'),
 (SELECT count(DISTINCT tenant_id) FROM identity.users),
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id='tenant-hot' AND user_id='user-1')`).Scan(&engine, &columns, &indexes, &users, &usersWithProfiles, &identifiers, &positions, &hot, &tenants, &dense); err != nil || users != 20000 || usersWithProfiles != 10000 || identifiers != 40123 || positions != 19999 || hot != 16000 || tenants != 9 || dense != 128 {
		t.Fatal("representative native identifier corpus unavailable", users, identifiers, positions, hot, tenants, dense, err)
	}
	t.Logf("engine=%s; users=%d profiles=%d identifiers=%d frontiers=%d hot-tenant-users=%d tenants=%d dense-subject-identifiers=%d (64 email, 64 phone); columns:\n%s\nindexes:\n%s", engine, users, usersWithProfiles, identifiers, positions, hot, tenants, dense, columns, indexes)
	t.Log("New staged adapter queries have no predecessor. Actual schema and analyzed synthetic corpus, normal unforced planner, one reserved native connection, exact Work fixed OID/binary encoding, one discarded warmup and three warm client samples. Statements are read-only and use the owning transaction profile; timings include native transfer/decoding/validation but exclude pool/transaction setup, encoding, EXPLAIN and rollback. This is query evidence, not tracked-cohort qualification, whole-fragment/whole-export, cold-cache, lock-contention or production latency proof. Each fragment performs one frontier read plus one kind projection; admission captures a separate frontier.")

	for _, target := range []struct {
		name, tenant, user string
		frontier           int
		contacts           int
		identityRows       int
		profile            bool
	}{
		{"dense-filtered", "tenant-hot", "user-1", 1, 64, 1, false},
		{"hot-sparse", "tenant-hot", "user-2", 1, 1, 1, true},
		{"cold-sparse", "tenant-1", "user-16001", 1, 1, 1, false},
		{"other-kind-only", "tenant-hot", "user-3", 1, 0, 1, false},
		{"empty-subject", "tenant-hot", "user-4", 1, 0, 1, true},
		{"missing-tracking", "tenant-0", "user-20000", 0, 1, 1, true},
		{"wrong-tenant", "tenant-1", "user-1", 0, 0, 0, false},
		{"missing-subject", "tenant-hot", "user-absent", 0, 0, 0, false},
	} {
		t.Run(target.name, func(t *testing.T) {
			for _, query := range []struct {
				name, sql, index, kind string
				args                   []any
				returned               int
			}{
				{"frontier", privacyIdentifierFrontierSQL, "lifecycle_positions_pkey", "", []any{target.tenant, target.user}, target.frontier},
				{"identity", privacyIdentityProjectionSQL, "users_pkey", "", []any{target.tenant, target.user}, target.identityRows},
				{"email", privacyIdentifierProjectionSQL, "identifiers_pkey", "email", []any{target.tenant, target.user, "email", int32(129)}, target.contacts},
				{"phone", privacyIdentifierProjectionSQL, "identifiers_pkey", "phone", []any{target.tenant, target.user, "phone", int32(129)}, target.contacts},
			} {
				t.Run(query.name, func(t *testing.T) {
					parameters, err := workParameters(query.sql, query.args)
					if err != nil {
						t.Fatal("validate actual Work arguments", err)
					}
					codecs := pgtype.NewMap()
					values, oids, formats, err := encodeWorkParameters(codecs, parameters)
					if err != nil {
						t.Fatal("encode actual Work bindings", err)
					}
					types := make([]string, len(query.args))
					for i, arg := range query.args {
						types[i] = fmt.Sprintf("%T", arg)
					}
					t.Logf("exact SQL=%s; synthetic args=%v; native types=%v OIDs=%v formats=%v", query.sql, query.args, types, oids, formats)
					tx, err := conn.Begin(ctx)
					if err != nil {
						t.Fatal("begin bounded native query probe", err)
					}
					defer func() {
						cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
						defer stop()
						if err := tx.Rollback(cleanup); err != nil {
							t.Error("rollback identifier query probe", err)
						}
					}()
					if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
						t.Fatal("bound query probe", err)
					}
					native := tx.Conn().PgConn()
					var samples []time.Duration
					for sample := 0; sample <= 3; sample++ {
						started := time.Now()
						rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, query.sql, values, oids, formats, nil))
						count := 0
						lastID := ""
						for rows.Next() {
							if query.name == "identity" {
								var id, status string
								var name *string
								if err := rows.Scan(&id, &status, &name); err != nil || id != target.user || status != "active" || (name != nil) != target.profile || name != nil && *name != "Portable "+id {
									rows.Close()
									t.Fatal("identity projection changed scoped user or optional built-in name", err)
								}
							} else if query.kind == "" {
								var position string
								if err := rows.Scan(&position); err != nil || position != "1" {
									rows.Close()
									t.Fatal("frontier did not retain the exact subject position", err)
								}
							} else {
								var id, kind, canonical, display string
								var verified, primary bool
								var verifiedAt *time.Time
								if err := rows.Scan(&id, &kind, &canonical, &display, &verified, &primary, &verifiedAt); err != nil || kind != query.kind || id <= lastID || canonical == "" || display != "" || verified || primary || verifiedAt != nil {
									rows.Close()
									t.Fatal("projection changed kind, order or synthetic persisted values", err)
								}
								lastID = id
							}
							count++
						}
						queryErr := rows.Err()
						rows.Close()
						elapsed := time.Since(started)
						if queryErr != nil || count != query.returned {
							t.Fatal("native query returned a different scoped row count", count, query.returned, queryErr)
						}
						if sample != 0 {
							samples = append(samples, elapsed)
						}
					}
					minimum, maximum, total := samples[0], samples[0], time.Duration(0)
					for _, elapsed := range samples {
						minimum = min(minimum, elapsed)
						maximum = max(maximum, elapsed)
						total += elapsed
					}
					t.Logf("returned=%d; warm client samples=%v min=%s mean=%s max=%s", query.returned, samples, minimum, total/time.Duration(len(samples)), maximum)
					rows := pgx.RowsFromResultReader(codecs, native.ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query.sql, values, oids, formats, nil))
					lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
					if err != nil {
						t.Fatal("collect exact native executed query plan", err)
					}
					plan := strings.Join(lines, "\n")
					if !strings.Contains(plan, query.index) || !strings.Contains(plan, "Index Cond:") || !strings.Contains(plan, "tenant_id") || !strings.Contains(plan, "user_id") || strings.Contains(plan, "Seq Scan") {
						t.Fatal("portable projection lost its scoped primary-key access", plan)
					}
					if query.name == "identity" && !strings.Contains(plan, "user_profiles_pkey") {
						t.Fatal("the optional profile join lost its scoped primary-key access", plan)
					}
					t.Logf("instrumented server execution, examined/filter work and buffers:\n%s", plan)
				})
			}
		})
	}
}
