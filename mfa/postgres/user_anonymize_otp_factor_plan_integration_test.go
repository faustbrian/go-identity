//go:build integration

package mfapostgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgtype"
)

// Representative native storage/query evidence is separate from original
// kernel admission and public enrollment, which Reference composition proves.
func TestUserAnonymizeOTPFactorPageQueriesAtScale(t *testing.T) {
	testUserAnonymizeOTPFactorPageQueriesAtScale(t, true)
}

func TestUserAnonymizeOTPFactorPageWithoutManagementQueriesAtScale(t *testing.T) {
	testUserAnonymizeOTPFactorPageQueriesAtScale(t, false)
}

func testUserAnonymizeOTPFactorPageQueriesAtScale(t *testing.T, hasLabel bool) {
	t.Helper()
	history := userAnonymizeOTPFactorUnmanagedHistory()
	pageSQL, eraseSQL := userAnonymizeOTPFactorPageWithoutLabelSQL, userAnonymizeOTPFactorEraseWithoutLabelSQL
	if hasLabel {
		history = userAnonymizeOTPFactorHistory()
		pageSQL, eraseSQL = userAnonymizeOTPFactorPageSQL, userAnonymizeOTPFactorEraseSQL
	}
	f := newSSOOIDCJITFactorMigrationFixture(t, history)
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=4800 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'otp-plan-user-'||n::text,'active',1 FROM generate_series(1,6000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'otp-plan-user-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'otp-plan-user-%';
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,7,0,decode(md5(tenant_id||':'||user_id||':signup'),'hex'),'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'otp-plan-user-%';
CREATE TEMP TABLE anonymize_otp_plan_seed AS
 SELECT tenant_id,user_id,tenant_id||':'||user_id||':base' seed FROM identity.users WHERE user_id LIKE 'otp-plan-user-%'
 UNION ALL SELECT 'tenant-hot','otp-plan-user-1','dense-history:'||n::text FROM generate_series(1,6000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM anonymize_otp_plan_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.mfa.enable' FROM anonymize_otp_plan_seed;`
	factorSeed := `INSERT INTO identity_mfa.otp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,label,
 created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_'),
 3,1,1,'email',CASE WHEN user_id='otp-plan-user-1' THEN 'synthetic label' ELSE '' END,
 decode(md5(seed),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz
 FROM anonymize_otp_plan_seed;`
	if !hasLabel {
		factorSeed = `INSERT INTO identity.identifiers
 (tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES('tenant-hot','otp-plan-user-1','otp-plan-recipient','email','otp-plan@example.invalid',true,true,3,2,5,'2026-01-01T00:00:00Z');
INSERT INTO identity_mfa.otp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,
 created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN user_id='otp-plan-user-1' THEN 1 ELSE 3 END,1,1,'email',
 CASE WHEN user_id='otp-plan-user-1' THEN 'otp-plan-recipient' END,
 CASE WHEN user_id='otp-plan-user-1' THEN 3 END,CASE WHEN user_id='otp-plan-user-1' THEN 5 END,
 decode(md5(seed),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz
 FROM anonymize_otp_plan_seed;`
	}
	if _, err := f.pool.Raw().Exec(f.ctx, cohort+factorSeed+`ANALYZE identity_mfa.factor_authorities; ANALYZE identity_mfa.otp_factors;`); err != nil {
		t.Fatal("seed actual native OTP subject index distribution", err)
	}
	var engine, columns, indexes string
	var roots, factors, hot int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name IN('factor_authorities','otp_factors')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename IN('factor_authorities','otp_factors')),
 (SELECT count(*) FROM identity_mfa.factor_authorities),(SELECT count(*) FROM identity_mfa.otp_factors),
 (SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-hot')`).Scan(&engine, &columns, &indexes, &roots, &factors, &hot); err != nil || roots != 6000 || factors != 12000 || hot != 4800 {
		t.Fatal("native OTP query distribution differs from declared scale", roots, factors, hot, err)
	}
	t.Logf("label-installed=%t engine=%s columns=%s indexes=%s roots=%d factors=%d hot-tenant-subjects=%d; dense subject has 6001 rows", hasLabel, engine, columns, indexes, roots, factors, hot)
	t.Log("Insert-only isolated baseline, normal planner, no concurrent load/cold-cache/production latency claim. One discarded warmup and three warm client samples include native root/page reads, table shape lock/discovery, validations, up to 64 CAS erasures and one root CAS; exclude begin/rollback and diagnostic statements. Dense managed rows retain labels; dense unmanaged rows retain pending recipient references, so both variants erase the same bounded count without decrementing active factors. Exact admission/commit is separate Reference proof.")
	for _, target := range []struct {
		name, tenant, user string
		offset             int
		rows, examined     int
	}{
		{"dense-first", "tenant-hot", "otp-plan-user-1", -1, 65, 64},
		{"dense-middle", "tenant-hot", "otp-plan-user-1", 3000, 65, 64},
		{"dense-last", "tenant-hot", "otp-plan-user-1", 5999, 1, 1},
		{"dense-empty-tail", "tenant-hot", "otp-plan-user-1", 6000, 0, 0},
		{"hot-sparse", "tenant-hot", "otp-plan-user-2", -1, 1, 1},
		{"cold-sparse", "tenant-1", "otp-plan-user-4801", -1, 1, 1},
		{"no-match", "tenant-hot", "otp-plan-user-absent", -1, 0, 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			cursor := ""
			if target.offset >= 0 {
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id OFFSET $3 LIMIT 1`, target.tenant, target.user, target.offset).Scan(&cursor); err != nil {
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
					started := time.Now()
					page, err := eraseUserAnonymizeOTPFactorPage(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: identity.TenantID(target.tenant), UserID: identity.UserID(target.user)}, UserAnonymizeOTPFactorPage{Limit: 64, AfterFactorID: cursor})
					elapsed := time.Since(started)
					wantErased := 0
					if target.user == "otp-plan-user-1" {
						wantErased = target.examined
					}
					if err != nil || int(page.Examined) != target.examined || int(page.Erased) != wantErased || page.More != (target.rows == 65) {
						t.Fatal("native measured OTP page changed scope, traversal or bounded material effects", page, err)
					}
					if sample != 0 {
						samples = append(samples, elapsed)
						return
					}
					values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user)
					rootRows := 1
					if target.name == "no-match" {
						rootRows = 0
					}
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeFactorRootSQL, values, oids, formats, rootRows, 1, 1)
					values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, target.user, cursor, int32(65))
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), pageSQL, values, oids, formats, target.rows, 65, 65)
					if target.examined == 0 {
						return
					}
					rowVersion, rootVersion := "1", "7"
					if wantErased != 0 {
						rowVersion, rootVersion = "2", "8"
					}
					values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, target.user, page.NextFactorID, rowVersion)
					stateValue, err := pgtype.NewMap().Encode(pgtype.Int2OID, pgtype.BinaryFormatCode, int16(3), nil)
					if err != nil {
						t.Fatal(err)
					}
					values, oids, formats = append(values, stateValue), append(oids, pgtype.Int2OID), append(formats, pgtype.BinaryFormatCode)
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), eraseSQL, values, oids, formats, 0, 2, 2)
					values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, target.user, rootVersion, int32(0), int32(0))
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeOTPFactorAuthoritySQL, values, oids, formats, 0, 2, 2)
				}()
			}
			t.Logf("native borrowed OTP page warm client samples=%v; original writes rolled back per sample", samples)
		})
	}
}
