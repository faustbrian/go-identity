//go:build integration

package mfapostgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizeRecoveryPageQueriesAtScale(t *testing.T) {
	f, _ := newUserAnonymizeRecoveryFixture(t)
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=4800 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'recovery-plan-'||n::text,'active',1 FROM generate_series(1,6000) n;
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'recovery-plan-%';
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'recovery-plan-%';
 INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,7,0,decode(md5(tenant_id||':'||user_id||':signup'),'hex'),'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'recovery-plan-%';
 CREATE TEMP TABLE recovery_erasure_seed AS
 SELECT tenant_id,user_id,tenant_id||':'||user_id||':factor' AS seed,'identity.mfa.enable'::text AS purpose,
 CASE WHEN user_id='recovery-plan-2' THEN 64 ELSE 2 END AS code_count
 FROM identity.users WHERE user_id LIKE 'recovery-plan-%'
 UNION ALL SELECT 'tenant-hot','recovery-plan-1','dense-recovery:'||n::text,'identity.mfa.recovery-regenerate',2 FROM generate_series(1,6000) n;
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed),'hex'),tenant_id,purpose,decode(repeat('01',32),'hex'),1,decode('01','hex') FROM recovery_erasure_seed;
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(seed),'hex'),tenant_id,purpose FROM recovery_erasure_seed;
 INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,
 created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_'),
 3,1,1,'SHA1',6,30,1,'synthetic issuer',decode(md5(seed),'hex'),'identity.mfa.enable',
 '2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz FROM recovery_erasure_seed WHERE purpose='identity.mfa.enable';
 INSERT INTO identity_mfa.recovery_sets
 (tenant_id,user_id,set_id,factor_id,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_'),
 translate(rtrim(encode(decode(md5(tenant_id||':'||user_id||':factor'),'hex'),'base64'),'='),'+/','-_'),
 1,2,3,code_count,1,decode(md5(seed),'hex'),purpose,'2026-01-01T00:00:00Z'::timestamptz FROM recovery_erasure_seed;
 INSERT INTO identity_mfa.recovery_codes(tenant_id,set_id,code_index,digest)
 SELECT tenant_id,set_id,n,sha256(convert_to(set_id||':'||n::text,'UTF8')) FROM identity_mfa.recovery_sets
 CROSS JOIN LATERAL generate_series(0,code_count-1) n WHERE user_id LIKE 'recovery-plan-%';
 ANALYZE identity_mfa.factor_authorities; ANALYZE identity_mfa.recovery_sets; ANALYZE identity_mfa.recovery_codes;`
	if _, err := f.pool.Raw().Exec(f.ctx, cohort); err != nil {
		t.Fatal("seed actual native recovery history and tenant skew", err)
	}
	installUserAnonymizeRecoverySchema(t, f)
	var engine, columns, indexes string
	var roots, sets, codes, hot int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name)||' collation='||COALESCE(collation_name,'none'),',' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name IN('recovery_sets','recovery_codes')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename IN('recovery_sets','recovery_codes')),
 (SELECT count(*) FROM identity_mfa.factor_authorities),(SELECT count(*) FROM identity_mfa.recovery_sets),
 (SELECT count(*) FROM identity_mfa.recovery_codes),(SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-hot')`).Scan(&engine, &columns, &indexes, &roots, &sets, &codes, &hot); err != nil || roots != 6001 || sets != 12003 || codes != 24068 || hot != 4800 {
		t.Fatal("native recovery measurement corpus differs from declared scale", roots, sets, codes, hot, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s roots=%d sets=%d codes=%d hot-tenant-subjects=%d; dense subject has 6001 sets", engine, columns, indexes, roots, sets, codes, hot)
	t.Log("New-query incremental cost only: isolated insert-only baseline, normal planner, no concurrent load, cold-cache or production-latency claim. One warmup plus three warm client samples include native root/set/code reads, validations, set/digest/root writes and trigger work; exclude begin/rollback, admission and diagnostics. One set has at most 64 code rows; trigger parent checks are indexed per changed code.")
	for _, target := range []struct {
		name, tenant, user string
		offset             int
		setRows, codeRows  int
	}{
		{"dense-first", "tenant-hot", "recovery-plan-1", -1, 2, 2},
		{"dense-middle", "tenant-hot", "recovery-plan-1", 3000, 2, 2},
		{"dense-last", "tenant-hot", "recovery-plan-1", 5999, 1, 2},
		{"dense-empty-tail", "tenant-hot", "recovery-plan-1", 6000, 0, 0},
		{"maximum-code-set", "tenant-hot", "recovery-plan-2", -1, 1, 64},
		{"hot-sparse", "tenant-hot", "recovery-plan-3", -1, 1, 2},
		{"cold-sparse", "tenant-1", "recovery-plan-4801", -1, 1, 2},
		{"no-match", "tenant-hot", "recovery-plan-absent", -1, 0, 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			cursor := ""
			if target.offset >= 0 {
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT set_id FROM identity_mfa.recovery_sets WHERE tenant_id=$1 AND user_id=$2 ORDER BY set_id OFFSET $3 LIMIT 1`, target.tenant, target.user, target.offset).Scan(&cursor); err != nil {
					t.Fatal(err)
				}
			}
			var samples []time.Duration
			for sample := 0; sample < 4; sample++ {
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer tx.Rollback(context.Background())
					if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'`); err != nil {
						t.Fatal(err)
					}
					if sample == 0 {
						if _, err := tx.Exec(f.ctx, "SAVEPOINT recovery_owner_measurement"); err != nil {
							t.Fatal(err)
						}
					}
					started := time.Now()
					page, err := eraseUserAnonymizeRecoveryPage(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: identity.TenantID(target.tenant), UserID: identity.UserID(target.user)}, UserAnonymizeRecoveryPage{AfterSetID: cursor})
					elapsed := time.Since(started)
					if err != nil || int(page.Examined) != min(target.setRows, 1) || int(page.ErasedCodes) != target.codeRows || page.Retired || page.More != (target.setRows == 2) {
						t.Fatal("measured native recovery page changed scope or bounded effects", page, err)
					}
					if sample != 0 {
						samples = append(samples, elapsed)
						return
					}
					if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT recovery_owner_measurement"); err != nil {
						t.Fatal(err)
					}
					rootRows := 1
					if target.name == "no-match" {
						rootRows = 0
					}
					values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user)
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeFactorRootSQL, values, oids, formats, rootRows, 1, 1)
					proveUserAnonymizeRecoverySetPagePlan(t, f.ctx, tx.Conn().PgConn(), target.tenant, target.user, cursor, target.setRows)
					if target.codeRows == 0 {
						return
					}
					values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, page.NextSetID)
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeRecoveryCodeRowsSQL, values, oids, formats, target.codeRows, 65, 65)
					// The owner measurement was rolled back to inspect real writes
					// with original custody, including each per-code parent guard.
					values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, target.user, page.NextSetID, "2")
					encoded, err := pgtype.NewMap().Encode(pgtype.Int2OID, pgtype.BinaryFormatCode, int16(3), nil)
					if err != nil {
						t.Fatal(err)
					}
					values, oids, formats = append(values, encoded), append(oids, pgtype.Int2OID), append(formats, pgtype.BinaryFormatCode)
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeRecoveryRetireSQL, values, oids, formats, 0, 2, 2)
					values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, target.user, page.NextSetID)
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeRecoveryEraseSQL, values, oids, formats, 0, 65, 65)
					values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, target.user, "7", int32(0))
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeRecoveryAuthoritySQL, values, oids, formats, 0, 2, 2)
				}()
			}
			t.Logf("native one-set owner warm client samples=%v; original writes rolled back per sample", samples)
		})
	}
}

func proveUserAnonymizeRecoverySetPagePlan(t *testing.T, ctx context.Context, native *pgconn.PgConn, tenant, user, cursor string, expected int) {
	t.Helper()
	values, oids, formats := privacyTOTPPlanBindings(t, tenant, user, cursor)
	rows := pgx.RowsFromResultReader(pgtype.NewMap(), native.ExecParams(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+userAnonymizeRecoverySetPageSQL, values, oids, formats, nil))
	wire, err := pgx.CollectOneRow(rows, pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("native exact-subject two-row set plan:\n%s", wire)
	type node struct {
		Relation  string  `json:"Relation Name"`
		Condition string  `json:"Index Cond"`
		Rows      float64 `json:"Actual Rows"`
		Loops     float64 `json:"Actual Loops"`
		Filtered  float64 `json:"Rows Removed by Filter"`
		Plans     []node  `json:"Plans"`
	}
	var plans []struct{ Plan node }
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 || plans[0].Plan.Rows != float64(expected) {
		t.Fatal("native set plan changed its expected page", err)
	}
	accesses := 0
	var inspect func(node)
	inspect = func(n node) {
		if n.Relation == "recovery_sets" {
			accesses++
			var lower, upper bool
			for _, bound := range strings.Split(n.Condition, " AND ") {
				if at := strings.Index(bound, " > "); at >= 0 {
					key := bound[:at]
					lower = strings.Contains(key, "ROW(") && strings.Contains(key, "tenant_id") && strings.Contains(key, "user_id") && strings.Contains(key, "set_id")
				}
				if at := strings.Index(bound, " <= "); at >= 0 {
					key := bound[:at]
					upper = strings.Contains(key, "ROW(") && strings.Contains(key, "tenant_id") && strings.Contains(key, "user_id") && !strings.Contains(key, "set_id")
				}
			}
			if !lower || !upper ||
				n.Filtered != 0 || (n.Rows+n.Filtered)*n.Loops > 2 {
				t.Error("set page did not constrain full-key lower and exact-subject upper ranges before its two-row limit", n.Condition, n.Rows, n.Loops, n.Filtered)
			}
		}
		for _, child := range n.Plans {
			inspect(child)
		}
	}
	inspect(plans[0].Plan)
	if accesses != 1 {
		t.Fatal("set page did not have one exact native relation access", accesses)
	}
}
