//go:build integration

package mfapostgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgtype"
)

// Storage/query measurements do not prove original consumer admission. The
// real Reference witness separately supplies committed account admission.
func TestUserAnonymizeTOTPFactorPageQueriesAtScale(t *testing.T) {
	proveUserAnonymizeTOTPFactorPageQueriesAtScale(t, true)
}

func TestUserAnonymizeTOTPFactorPageWithoutManagementQueriesAtScale(t *testing.T) {
	proveUserAnonymizeTOTPFactorPageQueriesAtScale(t, false)
}

func proveUserAnonymizeTOTPFactorPageQueriesAtScale(t *testing.T, withManagement bool) {
	t.Helper()
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	var source migrations.Source = FactorVerificationMigrationSource{Base: base, Version: 5}
	if withManagement {
		source = FactorManagementMigrationSource{Base: source, Version: 6}
	}
	pageSQL, eraseSQL := userAnonymizeTOTPFactorPageWithoutLabelSQL, userAnonymizeTOTPFactorEraseWithoutLabelSQL
	if withManagement {
		pageSQL, eraseSQL = userAnonymizeTOTPFactorPageSQL, userAnonymizeTOTPFactorEraseSQL
	}
	f := newSSOOIDCJITFactorMigrationFixture(t, source)
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=4800 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'plan-user-'||n::text,'active',1 FROM generate_series(1,6000) n;
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'plan-user-%';
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims WHERE purpose='identity.password.signup'
 AND command_id<>decode(repeat('01',16),'hex');
 INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,7,0,decode(md5(tenant_id||':'||user_id||':signup'),'hex'),'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'plan-user-%';
 CREATE TEMP TABLE anonymize_totp_seed AS
 SELECT tenant_id,user_id,tenant_id||':'||user_id||':base' AS seed FROM identity.users WHERE user_id LIKE 'plan-user-%'
 UNION ALL SELECT 'tenant-hot','plan-user-1','dense-history:'||n::text FROM generate_series(1,6000) n;
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM anonymize_totp_seed;
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.mfa.enable' FROM anonymize_totp_seed;
 INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,
 created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_'),
 3,1,1,'SHA1',6,30,1,'synthetic issuer',
 decode(md5(seed),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz
 FROM anonymize_totp_seed;`
	if _, err := f.pool.Raw().Exec(f.ctx, cohort); err != nil {
		t.Fatal("seed actual native subject index distribution", err)
	}
	materialSQL := `UPDATE identity_mfa.totp_factors SET state=1,encrypted_secret=decode('01','hex') WHERE user_id='plan-user-1'`
	if withManagement {
		materialSQL = `UPDATE identity_mfa.totp_factors SET label='synthetic label' WHERE user_id='plan-user-1'`
	}
	if _, err := f.pool.Raw().Exec(f.ctx, materialSQL); err != nil {
		t.Fatal("seed native material for selected physical schema", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE identity_mfa.factor_authorities; ANALYZE identity_mfa.totp_factors`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var roots, factors, hot int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name IN('factor_authorities','totp_factors')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename IN('factor_authorities','totp_factors')),
 (SELECT count(*) FROM identity_mfa.factor_authorities),(SELECT count(*) FROM identity_mfa.totp_factors),
 (SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-hot')`).Scan(&engine, &columns, &indexes, &roots, &factors, &hot); err != nil || roots != 6000 || factors != 12000 || hot != 4800 {
		t.Fatal("native query distribution differs from declared scale", roots, factors, hot, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s roots=%d factors=%d hot-tenant-subjects=%d; dense subject has6001 retained rows", engine, columns, indexes, roots, factors, hot)
	t.Log("Seeded isolated native baseline, normal planner, no concurrent load/cold-cache/production latency claim. One discarded warmup and three warm client samples include native root/page reads, physical-schema selection, validations, up to64 CAS erasures and one root CAS; exclude begin/rollback and diagnostic statements. Exact admission/commit is separate Reference proof.")
	for _, target := range []struct {
		name, tenant, user string
		offset             int
		rows, examined     int
	}{
		{"dense-first", "tenant-hot", "plan-user-1", -1, 65, 64},
		{"dense-middle", "tenant-hot", "plan-user-1", 3000, 65, 64},
		{"dense-last", "tenant-hot", "plan-user-1", 5999, 1, 1},
		{"dense-empty-tail", "tenant-hot", "plan-user-1", 6000, 0, 0},
		{"hot-sparse", "tenant-hot", "plan-user-2", -1, 1, 1},
		{"cold-sparse", "tenant-1", "plan-user-4801", -1, 1, 1},
		{"no-match", "tenant-hot", "plan-user-absent", -1, 0, 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			cursor := ""
			if target.offset >= 0 {
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id OFFSET $3 LIMIT 1`, target.tenant, target.user, target.offset).Scan(&cursor); err != nil {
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
					page, err := eraseUserAnonymizeTOTPFactorPage(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: identity.TenantID(target.tenant), UserID: identity.UserID(target.user)}, UserAnonymizeTOTPFactorPage{Limit: 64, AfterFactorID: cursor})
					elapsed := time.Since(started)
					wantErased := 0
					if target.user == "plan-user-1" {
						wantErased = target.examined
					}
					if err != nil || int(page.Examined) != target.examined || int(page.Erased) != wantErased || page.More != (target.rows == 65) {
						t.Fatal("native measured page changed scope, traversal or bounded material effects", page, err)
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
					if target.examined != 0 {
						values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, target.user, page.NextFactorID, "1")
						encoded, err := pgtype.NewMap().Encode(pgtype.Int2OID, pgtype.BinaryFormatCode, int16(3), nil)
						if err != nil {
							t.Fatal(err)
						}
						values, oids, formats = append(values, encoded), append(oids, pgtype.Int2OID), append(formats, pgtype.BinaryFormatCode)
						// The measured owner already changed material rows to version2;
						// use their actual current native version for point-write plans.
						if wantErased != 0 {
							versionValues, _, _ := privacyTOTPPlanBindings(t, "2")
							values[3] = versionValues[0]
						}
						privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), eraseSQL, values, oids, formats, 0, 2, 2)
						rootVersion := "7"
						if wantErased != 0 {
							rootVersion = "8"
						}
						values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, target.user, rootVersion, int32(0), int32(0))
						privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeTOTPFactorAuthoritySQL, values, oids, formats, 0, 2, 2)
					}
				}()
			}
			t.Logf("native borrowed page warm client samples=%v; original writes rolled back per sample", samples)
		})
	}
}
