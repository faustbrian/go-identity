//go:build integration

package mfapostgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// These are retained native creation origins, not authentication or fabricated
// committed replacement commands. Reference proves genuine public disposal.
func TestUserAnonymizeReplacementOutputOriginQueriesAtScale(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, replacementOutputOriginHistory())
	if _, err := f.pool.Raw().Exec(f.ctx, replacementOutputOriginsSeedSQL); err != nil {
		t.Fatal("seed retained native factor origins", err)
	}
	for _, method := range []struct{ name, query, table string }{
		{"totp", userAnonymizeTOTPReplacementOutputPageSQL, "identity_mfa.totp_factors"},
		{"otp", userAnonymizeOTPReplacementOutputPageSQL, "identity_mfa.otp_factors"},
	} {
		t.Run(method.name, func(t *testing.T) {
			for _, target := range []struct {
				name, tenant, user string
				offset, expected   int
			}{
				{"dense-first", "tenant-hot", "origin-1", -1, 65},
				{"dense-middle", "tenant-hot", "origin-1", 3000, 65},
				{"dense-tail", "tenant-hot", "origin-1", 5999, 1},
				{"empty-tail", "tenant-hot", "origin-1", 6000, 0},
				{"hot-sparse", "tenant-hot", "origin-2", -1, 1},
				{"cold-sparse", "tenant-1", "origin-4801", -1, 1},
				{"absent-subject", "tenant-hot", "absent", -1, 0},
				{"foreign-tenant", "absent", "origin-1", -1, 0},
			} {
				t.Run(target.name, func(t *testing.T) {
					cursor := ""
					if target.offset >= 0 {
						if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id FROM `+method.table+` WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id OFFSET $3 LIMIT 1`, target.tenant, target.user, target.offset).Scan(&cursor); err != nil {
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
							origins, err := readUserAnonymizeReplacementOutputOrigins(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: identity.TenantID(target.tenant), UserID: identity.UserID(target.user)}, cursor, 64, method.query)
							elapsed := time.Since(started)
							if err != nil || len(origins) != target.expected {
								t.Fatal("bounded prefix lost unrelated origins", len(origins), err)
							}
							for _, origin := range origins {
								if origin.original != "" {
									t.Fatal("enrollment origin became replacement authority")
								}
							}
							if sample != 0 {
								samples = append(samples, elapsed)
								return
							}
							values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user, cursor, int32(65))
							privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), method.query, values, oids, formats, target.expected, 65, 65)
						}()
					}
					t.Logf("origin prefix query, one discarded warmup and three warm client samples=%v; 12000 method rows, 6000 subjects, 4800 hot-tenant subjects and 6001 dense-subject rows; no forced planner, concurrent-load, cold-cache or production-latency claim", samples)
				})
			}
		})
	}
	var engine, indexes string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),(SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename IN('totp_factors','otp_factors'))`).Scan(&engine, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s; indexes=%s; typed query bindings=text,text,text,int4", engine, indexes)
}

func replacementOutputOriginHistory() migrations.Source {
	base := otpReplacementNativeRemovalHistory()
	management := FactorRemovalMigrationSource{Base: FactorManagementMigrationSource{Base: base, Version: 11}, Version: 12}
	return otpReplacementMigrationFixtureSource(TOTPReplacementMigrationSource{Base: management, Version: 13}, 14)
}

func TestUserAnonymizeReplacementOutputRetainsActiveAndRevokedOrigins(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, replacementOutputOriginHistory())
	if _, err := f.pool.Raw().Exec(f.ctx, replacementOutputOriginsSeedSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5('replacement:'||n),'hex'),'tenant-hot','identity.mfa.factor-update',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM generate_series(1,2) n;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5('replacement:'||n),'hex'),'tenant-hot','identity.mfa.factor-update' FROM generate_series(1,2) n;
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES('tenant-hot','origin-2','replacement-recipient','email','replacement@example.invalid',true,true,1,2,1,'2026-01-01T00:00:00Z');
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(md5('replacement-activation'),'hex'),'tenant-hot','identity.mfa.otp-verify',decode(repeat('01',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(md5('replacement-activation'),'hex'),'tenant-hot','identity.mfa.otp-verify');
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,replaces_factor_id,replaces_version)
 SELECT p.tenant_id,p.user_id,translate(rtrim(encode(decode(md5('replacement-totp:'||n),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN n=1 THEN 2 ELSE 3 END,1,7,'SHA1',6,30,1,'synthetic issuer',CASE WHEN n=1 THEN decode('01','hex') END,
 decode(md5('replacement:'||n),'hex'),'identity.mfa.factor-update',p.created_at,p.enrollment_expires_at,
 CASE WHEN n=1 THEN '2026-01-01T00:01:00Z'::timestamptz END,p.factor_id,2
 FROM identity_mfa.totp_factors p CROSS JOIN generate_series(1,2) n WHERE p.tenant_id='tenant-hot' AND p.user_id='origin-2';
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before,replaces_factor_id,replaces_version)
 SELECT p.tenant_id,p.user_id,translate(rtrim(encode(decode(md5('replacement-otp:'||n),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN n=1 THEN 2 ELSE 3 END,1,7,'email',CASE WHEN n=1 THEN 'replacement-recipient' END,CASE WHEN n=1 THEN 1 END,CASE WHEN n=1 THEN 1 END,
 decode(md5('replacement:'||n),'hex'),'identity.mfa.factor-update',p.created_at,p.enrollment_expires_at,
 CASE WHEN n=1 THEN '2026-01-01T00:01:00Z'::timestamptz END,CASE WHEN n=1 THEN decode(md5('replacement-activation'),'hex') END,
 CASE WHEN n=1 THEN 1 END,CASE WHEN n=1 THEN 1 END,p.factor_id,2
 FROM identity_mfa.otp_factors p CROSS JOIN generate_series(1,2) n WHERE p.tenant_id='tenant-hot' AND p.user_id='origin-2';`); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-hot", UserID: "origin-2"}
	for _, query := range []string{userAnonymizeTOTPReplacementOutputPageSQL, userAnonymizeOTPReplacementOutputPageSQL} {
		origins, err := readUserAnonymizeReplacementOutputOrigins(f.ctx, tx, scope, "", 64, query)
		if err != nil || len(origins) != 3 {
			t.Fatal("native retained origins were lost", len(origins), err)
		}
		candidates := 0
		for _, origin := range origins {
			if origin.original != "" {
				candidates++
			}
		}
		if candidates != 2 {
			t.Fatal("active or revoked successor lost original command lineage", candidates)
		}
		cursor, visited := "", 0
		for visited < 3 {
			prefix, err := readUserAnonymizeReplacementOutputOrigins(f.ctx, tx, scope, cursor, 1, query)
			if err != nil || len(prefix) == 0 || len(prefix) > 2 {
				t.Fatal("bounded prefix skipped nonreplacement origin", len(prefix), err)
			}
			cursor = prefix[0].factor
			visited++
		}
		tail, err := readUserAnonymizeReplacementOutputOrigins(f.ctx, tx, scope, cursor, 1, query)
		if err != nil || len(tail) != 0 {
			t.Fatal("native origin prefix did not exhaust", len(tail), err)
		}
	}
}

func TestUserAnonymizeReplacementOutputHeldBeforeOptionalSchema(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2})
	user, signup := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,0,$2,'identity.password.signup')`, user, signup); err != nil {
		t.Fatal(err)
	}
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	cursorID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	cursor := string(cursorID)
	for _, operation := range []func() (UserAnonymizeReplacementOutputPageResult, error){
		func() (UserAnonymizeReplacementOutputPageResult, error) {
			return EraseUserAnonymizeTOTPReplacementOutputPage(f.ctx, tx, scope, selection, UserAnonymizeTOTPReplacementOutputPage{AfterFactorID: cursor, Limit: 1})
		},
		func() (UserAnonymizeReplacementOutputPageResult, error) {
			return EraseUserAnonymizeOTPReplacementOutputPage(f.ctx, tx, scope, selection, UserAnonymizeOTPReplacementOutputPage{AfterFactorID: cursor, Limit: 1})
		},
	} {
		got, err := operation()
		if err != nil || got != (UserAnonymizeReplacementOutputPageResult{Held: true}) {
			t.Fatal("hold inspected optional native schema or disclosed progress", got, err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

const replacementOutputOriginsSeedSQL = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=4800 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,'origin-'||n,'active',1 FROM generate_series(1,6000) n;
CREATE TEMP TABLE replacement_origin_seed AS
 SELECT tenant_id,user_id,tenant_id||':'||user_id seed FROM identity.users WHERE user_id LIKE 'origin-%'
 UNION ALL SELECT 'tenant-hot','origin-1','dense-origin:'||n FROM generate_series(1,6000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM replacement_origin_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.mfa.enable' FROM replacement_origin_seed;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'origin-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup' FROM identity.users WHERE user_id LIKE 'origin-%';
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,7,0,decode(md5(tenant_id||':'||user_id||':signup'),'hex'),'identity.password.signup' FROM identity.users WHERE user_id LIKE 'origin-%';
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_'),3,1,1,'SHA1',6,30,1,'synthetic issuer',decode(md5(seed),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz FROM replacement_origin_seed;
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(seed||':otp'),'hex'),'base64'),'='),'+/','-_'),3,1,1,'email',decode(md5(seed),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz FROM replacement_origin_seed;
ANALYZE identity_mfa.totp_factors; ANALYZE identity_mfa.otp_factors;`
