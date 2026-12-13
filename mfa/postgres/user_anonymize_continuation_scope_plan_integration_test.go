//go:build integration

package mfapostgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Schema-valid SQL fixtures measure the native statements, not canonical
// continuation decoding, public consumer admission or authentication.
func TestUserAnonymizeContinuationScopeQueriesAtScale(t *testing.T) {
	base := ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
	f := newSSOOIDCJITFactorMigrationFixture(t, UserAnonymizeContinuationScopeMigrationSource{
		Base: base, Version: 3, IndexVersion: 4,
	})
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=4800 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'scope-plan-user-'||n::text,'active',1 FROM generate_series(1,6000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'scope-plan-user-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'scope-plan-user-%';
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,7,0,decode(md5(tenant_id||':'||user_id||':signup'),'hex'),'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'scope-plan-user-%';
CREATE TEMP TABLE continuation_scope_plan_seed AS
 SELECT tenant_id,user_id,tenant_id||':'||user_id||':scope' seed,
 substring(user_id FROM '[0-9]+$')::integer%3=0 disposed FROM identity.users
 WHERE user_id LIKE 'scope-plan-user-%' AND user_id<>'scope-plan-user-1'
 UNION ALL SELECT 'tenant-hot','scope-plan-user-1','dense-scope:'||n::text,n%2=0 FROM generate_series(1,6000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.magic-link.consume',decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM continuation_scope_plan_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.magic-link.consume' FROM continuation_scope_plan_seed;
UPDATE identity.commands SET state='committed',generation=1,attempt=1,lease_owner=decode(repeat('01',16),'hex'),
 lease_until=now(),heartbeat_at=now(),created_at=now(),updated_at=now(),result_version=1,terminal_class='committed',
 result=decode('01','hex'),terminal_at=now() WHERE purpose='identity.magic-link.consume';
INSERT INTO identity_mfa.continuations
 (tenant_id,user_id,continuation_id,source_preauth_id,origin_command_id,origin_purpose,origin_fingerprint,
 origin_generation,scope_digest,original_scope,state,version,max_attempts,attempts_remaining,issued_at,expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_'),
 translate(rtrim(encode(decode(md5(seed||':preauth'),'hex'),'base64'),'='),'+/','-_'),
 decode(md5(seed),'hex'),'identity.magic-link.consume',decode(repeat('01',32),'hex'),1,decode(repeat('02',32),'hex'),
 decode(repeat('03',512),'hex'),3,2,3,2,'2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz
 FROM continuation_scope_plan_seed;
UPDATE identity_mfa.continuations c SET original_scope=NULL,
 scope_erased_cascade_id='AAAAAAAAAAAAAAAAAAAAAA',scope_erased_generation=1
 FROM continuation_scope_plan_seed s WHERE s.disposed AND c.tenant_id=s.tenant_id
 AND c.origin_command_id=decode(md5(s.seed),'hex');
ANALYZE identity_mfa.continuations; ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims;`
	if _, err := f.pool.Raw().Exec(f.ctx, cohort); err != nil {
		t.Fatal("seed actual continuation schema, custody and mixed live/disposed distribution", err)
	}
	var engine, columns, indexes string
	var subjects, hot, total, live, disposed, denseLive int
	var ready bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='continuations'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename='continuations'),
 (SELECT count(*) FROM identity.users WHERE user_id LIKE 'scope-plan-user-%'),
 (SELECT count(*) FROM identity.users WHERE tenant_id='tenant-hot' AND user_id LIKE 'scope-plan-user-%'),
 count(*),count(original_scope),count(*) FILTER(WHERE original_scope IS NULL),
 count(*) FILTER(WHERE tenant_id='tenant-hot' AND user_id='scope-plan-user-1' AND original_scope IS NOT NULL)
 FROM identity_mfa.continuations`).Scan(&engine, &columns, &indexes, &subjects, &hot, &total, &live, &disposed, &denseLive); err != nil ||
		subjects != 6000 || hot != 4800 || total != 11999 || live != 6999 || disposed != 5000 || denseLive != 3000 {
		t.Fatal("continuation plan fixture differs from declared scale", subjects, hot, total, live, disposed, denseLive, err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, continuationScopeErasureReadySQL).Scan(&ready); err != nil || !ready {
		t.Fatal("actual partial live-scope index is not ready", err)
	}
	t.Logf("engine=%s columns=%s indexes=%s subjects=%d hot-tenant-subjects=%d rows=%d live=%d disposed=%d dense-live=%d",
		engine, columns, indexes, subjects, hot, total, live, disposed, denseLive)
	t.Logf("exact native page SQL=%s; exact native update SQL=%s", continuationScopeErasurePageSQL, continuationScopeErasureUpdateSQL)
	t.Log("Synthetic storage/query evidence only: 512-byte schema-valid scope payloads are not canonical signed continuations. Normal unforced planner, one connection, ANALYZE after one disposal pass, no concurrent load or cold-cache control. Discard one warmup, retain three client samples excluding binding/setup/EXPLAIN/transaction overhead. Page samples include transfer, typed row decoding, journal checks and row locks; point UPDATE samples include actual guarded writes restored by savepoint rollback. No public admission, complete erasure-page, production throughput or churn claim.")
	for _, target := range []struct {
		name, tenant, user string
		offset, rows       int
	}{
		{"dense-first", "tenant-hot", "scope-plan-user-1", -1, 65},
		{"dense-middle", "tenant-hot", "scope-plan-user-1", 1499, 65},
		{"dense-last", "tenant-hot", "scope-plan-user-1", 2998, 1},
		{"dense-final-cursor-tail", "tenant-hot", "scope-plan-user-1", 2999, 0},
		{"hot-sparse", "tenant-hot", "scope-plan-user-2", -1, 1},
		{"hot-disposed-only", "tenant-hot", "scope-plan-user-3", -1, 0},
		{"cold-sparse", "tenant-1", "scope-plan-user-4801", -1, 1},
		{"wrong-tenant", "tenant-1", "scope-plan-user-1", -1, 0},
		{"absent-subject", "tenant-hot", "scope-plan-user-absent", -1, 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			cursor := ""
			if target.offset >= 0 {
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT continuation_id FROM identity_mfa.continuations
 WHERE tenant_id=$1 AND user_id=$2 AND original_scope IS NOT NULL ORDER BY continuation_id OFFSET $3 LIMIT 1`,
					target.tenant, target.user, target.offset).Scan(&cursor); err != nil {
					t.Fatal("select fixture cursor from live scope ordering", err)
				}
			}
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if err := tx.Rollback(cleanup); err != nil {
					t.Error("rollback scoped plan probe", err)
				}
			}()
			if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
				t.Fatal(err)
			}
			values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user, cursor, int32(65))
			t.Logf("page native bindings=string,string,string,int32 OIDs=%v formats=%v; values withheld", oids, formats)
			privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), continuationScopeErasurePageSQL, values, oids, formats, target.rows, 65, 65)
			var samples []time.Duration
			var firstID string
			expectedScope := bytes.Repeat([]byte{0x03}, 512)
			codecs := pgtype.NewMap()
			for sample := 0; sample < 4; sample++ {
				started := time.Now()
				rows := pgx.RowsFromResultReader(codecs, tx.Conn().PgConn().ExecParams(f.ctx, continuationScopeErasurePageSQL, values, oids, formats, nil))
				after := cursor
				count := 0
				for rows.Next() {
					var id, source, purpose string
					var parent, digest, scope []byte
					var maximum int32
					var issued, expires time.Time
					var committed bool
					if err := rows.Scan(&id, &source, &purpose, &parent, &digest, &scope, &maximum, &issued, &expires, &committed); err != nil {
						rows.Close()
						clear(scope)
						t.Fatal("decode native measured scope row", err)
					}
					materialMatches := bytes.Equal(scope, expectedScope)
					clear(scope)
					if id <= after || !materialMatches || !committed {
						rows.Close()
						t.Fatal("measured scope page lost live material, order or committed original custody")
					}
					if count == 0 {
						firstID = id
					}
					count++
					after = id
				}
				rowErr := rows.Err()
				rows.Close()
				elapsed := time.Since(started)
				if rowErr != nil || count != target.rows {
					t.Fatal("measured page did not return its exact scoped cardinality", count, rowErr)
				}
				if sample != 0 {
					samples = append(samples, elapsed)
				}
			}
			t.Logf("native bounded scope page warm client samples=%v", samples)
			if target.name != "dense-first" {
				return
			}
			for _, point := range []struct {
				name, user string
				affected   int64
			}{
				{"live-point", target.user, 1},
				{"foreign-subject-point", "scope-plan-user-2", 0},
			} {
				t.Run(point.name, func(t *testing.T) {
					values, oids, formats := userAnonymizeTOTPVerificationPointBindings(t,
						target.tenant, point.user, firstID, "AAAAAAAAAAAAAAAAAAAAAA", "1", []byte(nil))
					t.Logf("update native bindings=string,string,string,string,string,[]byte(nil) OIDs=%v formats=%v; values withheld", oids, formats)
					if _, err := tx.Exec(f.ctx, "SAVEPOINT continuation_scope_point"); err != nil {
						t.Fatal(err)
					}
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), continuationScopeErasureUpdateSQL, values, oids, formats, 0, 1, 1)
					if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT continuation_scope_point"); err != nil {
						t.Fatal(err)
					}
					var samples []time.Duration
					for sample := 0; sample < 4; sample++ {
						started := time.Now()
						result := tx.Conn().PgConn().ExecParams(f.ctx, continuationScopeErasureUpdateSQL, values, oids, formats, nil).Read()
						elapsed := time.Since(started)
						if result.Err != nil || result.CommandTag.RowsAffected() != point.affected {
							t.Fatal("native point disposal affected unexpected rows", result.CommandTag.RowsAffected(), result.Err)
						}
						if sample != 0 {
							samples = append(samples, elapsed)
						}
						if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT continuation_scope_point"); err != nil {
							t.Fatal(err)
						}
					}
					t.Logf("native point UPDATE warm client samples=%v; each write restored by rollback", samples)
				})
			}
		})
	}
}
