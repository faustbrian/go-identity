//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

func userAnonymizeOTPFactorHistory() migrations.Source {
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	totp := FactorManagementMigrationSource{Base: FactorVerificationMigrationSource{Base: base, Version: 5}, Version: 6}
	otp := OTPSendMigrationSource{Base: OTPFactorMigrationSource{Base: FactorReferenceMigrationSource{Base: totp, Version: 13}, Version: 14}, Version: 15}
	return OTPFactorManagementMigrationSource{Base: OTPFactorVerificationMigrationSource{Base: otp, Version: 16}, Version: 17}
}

func userAnonymizeOTPFactorUnmanagedHistory() migrations.Source {
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	return OTPFactorMigrationSource{Base: FactorReferenceMigrationSource{Base: base, Version: 13}, Version: 14}
}

func TestUserAnonymizeOTPFactorPageWithoutManagement(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPFactorUnmanagedHistory())
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-a','otp-unmanaged-target','active',1),('tenant-a','otp-unmanaged-other','active',1);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(user_id||':signup'),'hex'),tenant_id,'identity.password.signup',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(user_id||':signup'),'hex'),tenant_id,'identity.password.signup' FROM identity.users;
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,7,CASE WHEN user_id='otp-unmanaged-target' THEN 1 ELSE 0 END,
 decode(md5(user_id||':signup'),'hex'),'identity.password.signup' FROM identity.users;
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 SELECT tenant_id,user_id,user_id||'-recipient','email',user_id||'@example.invalid',true,true,3,2,5,'2026-01-01T00:00:00Z'::timestamptz
 FROM identity.users;
CREATE TEMP TABLE otp_unmanaged_seed AS
 SELECT 'otp-unmanaged-target'::text user_id,n,n::smallint state FROM generate_series(1,3) n
 UNION ALL SELECT 'otp-unmanaged-other',4,1;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(n::text||':'||kind),'hex'),'tenant-a',purpose,decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM otp_unmanaged_seed CROSS JOIN (VALUES('create','identity.mfa.enable'),('activate','identity.mfa.otp-verify')) p(kind,purpose);
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(n::text||':'||kind),'hex'),'tenant-a',purpose
 FROM otp_unmanaged_seed CROSS JOIN (VALUES('create','identity.mfa.enable'),('activate','identity.mfa.otp-verify')) p(kind,purpose);
INSERT INTO identity_mfa.otp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,
 created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,
 activation_command_id,activation_before_version,activation_authority_before)
 SELECT 'tenant-a',user_id,translate(rtrim(encode(decode(lpad(to_hex(n),32,'0'),'hex'),'base64'),'='),'+/','-_'),
 state,1,7,'email',CASE WHEN state<>3 THEN user_id||'-recipient' END,CASE WHEN state<>3 THEN 3 END,CASE WHEN state<>3 THEN 5 END,
 decode(md5(n::text||':create'),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz,
 CASE WHEN state=2 THEN '2026-01-01T00:01:00Z'::timestamptz END,
 CASE WHEN state=2 THEN decode(md5(n::text||':activate'),'hex') END,CASE WHEN state=2 THEN 6 END,CASE WHEN state=2 THEN 6 END
 FROM otp_unmanaged_seed;`
	if _, err := f.pool.Raw().Exec(f.ctx, cohort); err != nil {
		t.Fatal("seed authentic native OTP schema without management metadata", err)
	}
	snapshot := func() string {
		t.Helper()
		var retained string
		err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_agg(retained ORDER BY factor_id)::text FROM (
 SELECT factor_id,CASE WHEN user_id='otp-unmanaged-target'
 THEN to_jsonb(f)-'state'-'row_version'-'identifier_id'-'identifier_version'-'verification_version'
 ELSE to_jsonb(f) END retained FROM identity_mfa.otp_factors f) factors`).Scan(&retained)
		if err != nil {
			t.Fatal("snapshot retained native OTP evidence", err)
		}
		return retained
	}
	before := snapshot()
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: "otp-unmanaged-target"}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	page, err := eraseUserAnonymizeOTPFactorPage(f.ctx, tx, scope, UserAnonymizeOTPFactorPage{Limit: 1})
	if err != nil || page.Examined != 1 || page.Erased != 1 || !page.More {
		_ = tx.Rollback(context.Background())
		t.Fatal("native OTP erasure required optional management metadata", page, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	var untouched int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.otp_factors
 WHERE user_id='otp-unmanaged-target' AND row_version=7 AND state<>3`).Scan(&untouched); err != nil || untouched != 2 {
		t.Fatal("borrowed unmanaged OTP page escaped caller rollback", untouched, err)
	}
	var cursor string
	for i := 0; i < 3; i++ {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		page, err := eraseUserAnonymizeOTPFactorPage(f.ctx, tx, scope, UserAnonymizeOTPFactorPage{Limit: 1, AfterFactorID: cursor})
		wantErased := uint16(1)
		if i == 2 {
			wantErased = 0
		}
		if err != nil || page.Held || page.Examined != 1 || page.Erased != wantErased || page.More != (i < 2) || page.NextFactorID <= cursor {
			_ = tx.Rollback(context.Background())
			t.Fatal("unmanaged OTP page lost bounded traversal or retained-row semantics", i, page, err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		cursor = page.NextFactorID
	}
	if after := snapshot(); after != before {
		t.Fatal("unmanaged OTP erasure changed original attribution or another subject")
	}
	var revoked, advanced int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE row_version=8)
 FROM identity_mfa.otp_factors WHERE user_id='otp-unmanaged-target' AND state=3
 AND identifier_id IS NULL AND identifier_version IS NULL AND verification_version IS NULL`).Scan(&revoked, &advanced); err != nil || revoked != 3 || advanced != 2 {
		t.Fatal("unmanaged OTP erasure left recipient material or rewrote safe history", revoked, advanced, err)
	}
	tx, err = f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	page, err = eraseUserAnonymizeOTPFactorPage(f.ctx, tx, scope, UserAnonymizeOTPFactorPage{Limit: 64})
	if err != nil || page.Examined != 3 || page.Erased != 0 || page.More {
		t.Fatal("unmanaged OTP replay rewrote already safe factors", page, err)
	}
	var version string
	var active int32
	if err := tx.QueryRow(f.ctx, userAnonymizeFactorRootSQL, "tenant-a", "otp-unmanaged-target").Scan(&version, &active); err != nil || version != "9" || active != 0 {
		t.Fatal("unmanaged OTP erasure lost confirmed-factor authority accounting", version, active, err)
	}
}

// Storage evidence deliberately borrows a real transaction over native
// migrations without fabricating kernel admission or claiming public enrollment.
// Reference composition must supply genuine enrollment and committed admission.
func TestUserAnonymizeOTPFactorPageStorage(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPFactorHistory())
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('tenant-a','otp-erasure-target','active',1),('tenant-a','otp-erasure-other','active',1),
 ('tenant-foreign','otp-erasure-target','active',1);
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'otp-erasure-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'otp-erasure-%';
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,7,CASE WHEN tenant_id='tenant-a' AND user_id='otp-erasure-target' THEN 4 ELSE 1 END,
 decode(md5(tenant_id||':'||user_id||':signup'),'hex'),'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'otp-erasure-%';
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 SELECT tenant_id,user_id,user_id||'-recipient','email',user_id||'@example.invalid',true,true,3,2,5,'2026-01-01T00:00:00Z'::timestamptz
 FROM identity.users WHERE user_id LIKE 'otp-erasure-%';
CREATE TEMP TABLE otp_erasure_seed AS
 SELECT 'tenant-a'::text tenant_id,'otp-erasure-target'::text user_id,n,
 CASE WHEN n<=3 THEN 2 WHEN n<=6 THEN 1 ELSE 3 END state FROM generate_series(1,130) n
 UNION ALL SELECT 'tenant-a','otp-erasure-other',131,2
 UNION ALL SELECT 'tenant-foreign','otp-erasure-target',1,2;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':'||n::text||':'||kind),'hex'),tenant_id,purpose,
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM otp_erasure_seed
 CROSS JOIN (VALUES('create','identity.mfa.enable'),('activate','identity.mfa.otp-verify'),('send','identity.mfa.otp-send')) p(kind,purpose);
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':'||n::text||':'||kind),'hex'),tenant_id,purpose FROM otp_erasure_seed
 CROSS JOIN (VALUES('create','identity.mfa.enable'),('activate','identity.mfa.otp-verify'),('send','identity.mfa.otp-send')) p(kind,purpose);
INSERT INTO identity_mfa.otp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,label,
 created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,
 activation_command_id,activation_before_version,activation_authority_before,last_send_command_id,last_send_before_version)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5('otp-erasure-factor-'||n::text),'hex'),'base64'),'='),'+/','-_'),
 state,1,7,'email',CASE WHEN state<>3 THEN user_id||'-recipient' END,CASE WHEN state<>3 THEN 3 END,CASE WHEN state<>3 THEN 5 END,
 CASE WHEN n<=9 OR n=131 THEN 'synthetic label' ELSE '' END,
 decode(md5(tenant_id||':'||user_id||':'||n::text||':create'),'hex'),'identity.mfa.enable',
 '2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz,
 CASE WHEN state=2 THEN '2026-01-01T00:01:00Z'::timestamptz END,
 CASE WHEN state=2 THEN decode(md5(tenant_id||':'||user_id||':'||n::text||':activate'),'hex') END,
 CASE WHEN state=2 THEN 6 END,CASE WHEN state=2 THEN 6 END,
 decode(md5(tenant_id||':'||user_id||':'||n::text||':send'),'hex'),5 FROM otp_erasure_seed;
INSERT INTO identity_mfa.otp_factor_verifications
 (proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
 SELECT translate(rtrim(encode(activation_command_id,'base64'),'='),'+/','-_'),tenant_id,user_id,factor_id,
 enrollment_version,7,activation_command_id,'identity.mfa.otp-verify',decode('01','hex')
 FROM identity_mfa.otp_factors WHERE state=2;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(md5('otp-erasure-control-totp'),'hex'),'tenant-a','identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 VALUES(decode(md5('otp-erasure-control-totp'),'hex'),'tenant-a','identity.mfa.enable');
INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,last_step,label,
 created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 VALUES('tenant-a','otp-erasure-target','AAAAAAAAAAAAAAAAAAAAAQ',2,1,1,'SHA1',6,30,1,'synthetic issuer',decode('01','hex'),1,'synthetic TOTP label',
 decode(md5('otp-erasure-control-totp'),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z','2026-01-01T00:01:00Z');`
	if _, err := f.pool.Raw().Exec(f.ctx, cohort); err != nil {
		t.Fatal("seed native pending/confirmed/revoked OTP factors and isolation controls", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: "otp-erasure-target"}
	before := userAnonymizeOTPRetainedSnapshot(t, f.ctx, f.pool.Raw())

	// Each successful page is committed independently; the next page borrows a
	// fresh transaction. This proves cursors are not in-process ownership state.
	traverse := func() (int, int, int) {
		t.Helper()
		var cursor string
		var examined, erased, changedPages int
		for pages := 0; pages < 27; pages++ {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			page, err := eraseUserAnonymizeOTPFactorPage(f.ctx, tx, scope, UserAnonymizeOTPFactorPage{Limit: 5, AfterFactorID: cursor})
			if err != nil || page.Held || page.Examined != 5 || page.NextFactorID <= cursor {
				_ = tx.Rollback(context.Background())
				t.Fatal("bounded native OTP traversal lost scope or cursor", pages, page, err)
			}
			examined += int(page.Examined)
			erased += int(page.Erased)
			if page.Erased != 0 {
				changedPages++
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			cursor = page.NextFactorID
			if !page.More {
				return examined, erased, changedPages
			}
		}
		t.Fatal("finite native OTP history did not terminate")
		return 0, 0, 0
	}
	// A provisional erasure must disappear when the caller rolls back.
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	page, err := eraseUserAnonymizeOTPFactorPage(f.ctx, tx, scope, UserAnonymizeOTPFactorPage{Limit: 64})
	if err != nil || page.Examined != 64 || page.Erased == 0 {
		_ = tx.Rollback(context.Background())
		t.Fatal("rollback witness selected no personal OTP material", page, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	assertUserAnonymizeOTPState(t, f, 9, "7", 4)

	// Invalid/exhausted authority and stale CAS deny without durable effects.
	for _, mode := range []string{"exhausted authority", "exhausted material row", "insufficient active count", "stale factor CAS", "stale authority CAS"} {
		t.Run(mode, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			var cursor, factor string
			var state int16
			if err := tx.QueryRow(f.ctx, `SELECT factor_id,state FROM identity_mfa.otp_factors
 WHERE tenant_id='tenant-a' AND user_id='otp-erasure-target' AND state=2 ORDER BY factor_id LIMIT 1`).Scan(&factor, &state); err != nil {
				t.Fatal(err)
			}
			if err := tx.QueryRow(f.ctx, `SELECT COALESCE(max(factor_id),'') FROM identity_mfa.otp_factors
 WHERE tenant_id='tenant-a' AND user_id='otp-erasure-target' AND factor_id<$1`, factor).Scan(&cursor); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "stale factor CAS":
				tag, err := tx.Exec(f.ctx, userAnonymizeOTPFactorEraseSQL, "tenant-a", "otp-erasure-target", factor, "6", state)
				if err != nil || tag.RowsAffected() != 0 {
					t.Fatal("stale row version erased an OTP factor", err)
				}
			case "stale authority CAS":
				tag, err := tx.Exec(f.ctx, userAnonymizeOTPFactorAuthoritySQL, "tenant-a", "otp-erasure-target", "6", int32(4), int32(1))
				if err != nil || tag.RowsAffected() != 0 {
					t.Fatal("stale factor generation advanced OTP authority", err)
				}
			default:
				query := `UPDATE identity_mfa.factor_authorities SET version=18446744073709551615 WHERE tenant_id='tenant-a' AND user_id='otp-erasure-target'`
				var args []any
				if mode == "exhausted material row" {
					query = `UPDATE identity_mfa.otp_factors SET row_version=18446744073709551615 WHERE tenant_id='tenant-a' AND user_id='otp-erasure-target' AND factor_id=$1`
					args = []any{factor}
				} else if mode == "insufficient active count" {
					query = `UPDATE identity_mfa.factor_authorities SET active_factors=0 WHERE tenant_id='tenant-a' AND user_id='otp-erasure-target'`
				}
				if _, err := tx.Exec(f.ctx, query, args...); err != nil {
					t.Fatal(err)
				}
				page, err := eraseUserAnonymizeOTPFactorPage(f.ctx, tx, scope, UserAnonymizeOTPFactorPage{Limit: 1, AfterFactorID: cursor})
				var denied identity.ForbiddenError
				if !errors.As(err, &denied) || page != (UserAnonymizeOTPFactorPageResult{}) {
					t.Fatal("exhaustion/count mismatch returned successful OTP erasure", page, err)
				}
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			assertUserAnonymizeOTPState(t, f, 9, "7", 4)
		})
	}
	examined, erased, changed := traverse()
	if examined != 130 || erased != 9 || changed == 0 {
		t.Fatal("native OTP traversal did not erase exactly its live recipients and retained labels", examined, erased, changed)
	}
	assertUserAnonymizeOTPState(t, f, 0, strconv.Itoa(7+changed), 1)
	if !reflect.DeepEqual(before, userAnonymizeOTPRetainedSnapshot(t, f.ctx, f.pool.Raw())) {
		t.Fatal("OTP erasure changed command/activation evidence, TOTP or foreign subjects")
	}
	// A fresh traversal sees no selected material and advances no generation.
	examined, erased, replayChanged := traverse()
	if examined != 130 || erased != 0 || replayChanged != 0 {
		t.Fatal("fresh OTP erasure worker found retained recipient material or rewrote safe rows", examined, erased, replayChanged)
	}
	assertUserAnonymizeOTPState(t, f, 0, strconv.Itoa(7+changed), 1)
	var safeUnchanged int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.otp_factors
 WHERE tenant_id='tenant-a' AND user_id='otp-erasure-target' AND state=3 AND row_version=7`).Scan(&safeUnchanged); err != nil || safeUnchanged != 121 {
		t.Fatal("safe retained OTP history was rewritten", safeUnchanged, err)
	}
}

func assertUserAnonymizeOTPState(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, material int, version string, active int32) {
	t.Helper()
	var actualMaterial int
	var actualVersion string
	var actualActive int32
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.otp_factors
 WHERE tenant_id='tenant-a' AND user_id='otp-erasure-target'
 AND (state<>3 OR identifier_id IS NOT NULL OR identifier_version IS NOT NULL OR verification_version IS NOT NULL OR label<>'')`).Scan(&actualMaterial); err != nil || actualMaterial != material {
		t.Fatal("OTP recipient material differs from expected durable state", actualMaterial, material, err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, userAnonymizeFactorRootSQL, "tenant-a", "otp-erasure-target").Scan(&actualVersion, &actualActive); err != nil || actualVersion != version || actualActive != active {
		t.Fatal("OTP cleanup did not preserve the exact other-method count and monotonic authority", actualVersion, actualActive, err)
	}
}

func userAnonymizeOTPRetainedSnapshot(t *testing.T, ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) []string {
	t.Helper()
	rows, err := q.Query(ctx, `SELECT kind,value FROM (
 SELECT 'otp'::text kind,(CASE WHEN tenant_id='tenant-a' AND user_id='otp-erasure-target'
 THEN to_jsonb(f)-'state'-'row_version'-'identifier_id'-'identifier_version'-'verification_version'-'label' ELSE to_jsonb(f) END)::text value
 FROM identity_mfa.otp_factors f
 UNION ALL SELECT 'totp',to_jsonb(f)::text FROM identity_mfa.totp_factors f
 UNION ALL SELECT 'reference',to_jsonb(f)::text FROM identity_mfa.factor_references f
 UNION ALL SELECT 'command',to_jsonb(f)::text FROM identity.commands f
 UNION ALL SELECT 'identifier',to_jsonb(f)::text FROM identity.identifiers f
 UNION ALL SELECT 'proof',to_jsonb(f)::text FROM identity_mfa.otp_factor_verifications f
 ) retained ORDER BY kind,value`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var kind, value string
		if err := rows.Scan(&kind, &value); err != nil {
			t.Fatal(err)
		}
		out = append(out, kind+":"+value)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
