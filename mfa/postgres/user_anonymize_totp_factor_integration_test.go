//go:build integration

package mfapostgres

import (
	"context"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeTOTPFactorPageWithoutManagement(t *testing.T) {
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	source := FactorVerificationMigrationSource{Base: base, Version: 5}
	f := newSSOOIDCJITFactorMigrationFixture(t, source)
	user, command := f.prepare(t, "identity.password.signup")
	other, otherCommand := f.prepare(t, "identity.password.signup")
	for _, subject := range []struct {
		user    string
		command []byte
	}{{user, command}, {other, otherCommand}} {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities
 (tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,1,$2,'identity.password.signup')`, subject.user, subject.command); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5($1::text||':unmanaged-totp:'||n::text),'hex'),'tenant-a','identity.mfa.enable',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM generate_series(1,3) n`, subject.user); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5($1::text||':unmanaged-totp:'||n::text),'hex'),'tenant-a','identity.mfa.enable'
 FROM generate_series(1,3) n`, subject.user); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,
 encrypted_secret,last_step,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 SELECT 'tenant-a',$1::text,translate(rtrim(encode(decode(md5($1::text||':unmanaged-totp:'||n::text),'hex'),'base64'),'='),'+/','-_'),
 n,1,1,'SHA1',6,30,1,'synthetic issuer',CASE WHEN n<3 THEN decode('01','hex') END,
 CASE WHEN n=2 THEN 1 END,decode(md5($1::text||':unmanaged-totp:'||n::text),'hex'),'identity.mfa.enable',
 '2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz,
 CASE WHEN n=2 THEN '2026-01-01T00:01:00Z'::timestamptz END FROM generate_series(1,3) n`, subject.user); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	var before string
	const retained = `SELECT jsonb_agg(CASE WHEN user_id=$1 THEN to_jsonb(t)-'state'-'row_version'-'encrypted_secret'-'last_step' ELSE to_jsonb(t) END
 ORDER BY tenant_id,user_id,factor_id)::text FROM identity_mfa.totp_factors t`
	if err := tx.QueryRow(f.ctx, retained, user).Scan(&before); err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}
	first, err := eraseUserAnonymizeTOTPFactorPage(f.ctx, tx, scope, UserAnonymizeTOTPFactorPage{Limit: 2})
	if err != nil || first.Held || first.Examined != 2 || !first.More || first.NextFactorID == "" {
		t.Fatal("native TOTP history without management did not support a bounded page", first, err)
	}
	last, err := eraseUserAnonymizeTOTPFactorPage(f.ctx, tx, scope, UserAnonymizeTOTPFactorPage{Limit: 2, AfterFactorID: first.NextFactorID})
	if err != nil || last.Held || last.Examined != 1 || last.More || last.NextFactorID <= first.NextFactorID || first.Erased+last.Erased != 2 {
		t.Fatal("unmanaged traversal lost native pending, active or safe historical factors", last, err)
	}
	var after string
	if err := tx.QueryRow(f.ctx, retained, user).Scan(&after); err != nil || before != after {
		t.Fatal("unmanaged cleanup changed retained native factor history", err)
	}
	var safe, changed, version, active, untouched int
	if err := tx.QueryRow(f.ctx, `SELECT count(*) FILTER(WHERE state=3 AND encrypted_secret IS NULL AND last_step IS NULL),
 count(*) FILTER(WHERE row_version=2) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$1`, user).Scan(&safe, &changed); err != nil || safe != 3 || changed != 2 {
		t.Fatal("unmanaged cleanup failed to revoke only native material rows", safe, changed, err)
	}
	wantVersion := 7
	if first.Erased != 0 {
		wantVersion++
	}
	if last.Erased != 0 {
		wantVersion++
	}
	if err := tx.QueryRow(f.ctx, `SELECT version,active_factors FROM identity_mfa.factor_authorities
 WHERE tenant_id='tenant-a' AND user_id=$1`, user).Scan(&version, &active); err != nil || version != wantVersion || active != 0 {
		t.Fatal("unmanaged cleanup did not preserve native factor authority accounting", version, active, err)
	}
	if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.totp_factors
 WHERE tenant_id='tenant-a' AND user_id=$1 AND row_version=1`, other).Scan(&untouched); err != nil || untouched != 3 {
		t.Fatal("unmanaged cleanup changed another subject's native factors", untouched, err)
	}
	replay, err := eraseUserAnonymizeTOTPFactorPage(f.ctx, tx, scope, UserAnonymizeTOTPFactorPage{Limit: 3})
	if err != nil || replay.Examined != 3 || replay.Erased != 0 || replay.More {
		t.Fatal("unmanaged replay changed already-safe native history", replay, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.totp_factors
 WHERE tenant_id='tenant-a' AND user_id=$1 AND row_version=1 AND state<>3`, user).Scan(&untouched); err != nil || untouched != 2 {
		t.Fatal("unmanaged cleanup escaped its borrowed transaction", untouched, err)
	}
}

// This storage seam borrows a real transaction over native migrations. It does
// not fabricate or prove kernel consumer admission; the Reference witness must
// invoke the public page owner after genuine committed anonymization admission.
func TestUserAnonymizeTOTPFactorPageStorage(t *testing.T) {
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	source := FactorManagementMigrationSource{Base: FactorVerificationMigrationSource{Base: base, Version: 5}, Version: 6}
	f := newSSOOIDCJITFactorMigrationFixture(t, source)
	user, command := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,3,$2,'identity.password.signup')`, user, command); err != nil {
		t.Fatal(err)
	}
	const cohort = `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5('totp-anonymize-'||n::text),'hex'),'tenant-a','identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM generate_series(1,130) n;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims WHERE purpose='identity.mfa.enable';`
	if _, err := f.pool.Raw().Exec(f.ctx, cohort); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,last_step,label,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 SELECT 'tenant-a',$1,translate(rtrim(encode(decode(md5('totp-anonymize-'||n::text),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN n<=3 THEN 2 WHEN n<=6 THEN 1 ELSE 3 END,1,1,'SHA1',6,30,1,'synthetic issuer',
 CASE WHEN n<=6 THEN decode('01','hex') END,CASE WHEN n<=3 THEN 1 END,
 CASE WHEN n<=9 THEN 'synthetic label' ELSE '' END,decode(md5('totp-anonymize-'||n::text),'hex'),'identity.mfa.enable',
 '2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz,
 CASE WHEN n<=3 THEN '2026-01-01T00:01:00Z'::timestamptz END FROM generate_series(1,130) n`, user); err != nil {
		t.Fatal(err)
	}
	other, otherCommand := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,1,$2,'identity.password.signup');`, other, otherCommand); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES(decode(md5('totp-anonymize-other-factor'),'hex'),'tenant-a','identity.mfa.enable',decode(repeat('01',32),'hex'),1,decode('01','hex'));
 INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(md5('totp-anonymize-other-factor'),'hex'),'tenant-a','identity.mfa.enable')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,last_step,label,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 SELECT tenant_id,$1,translate(rtrim(encode(decode(md5('totp-anonymize-other-factor'),'hex'),'base64'),'='),'+/','-_'),
 state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,last_step,label,
 decode(md5('totp-anonymize-other-factor'),'hex'),created_purpose,created_at,enrollment_expires_at,confirmed_at
 FROM identity_mfa.totp_factors WHERE user_id=$2 AND state=2 LIMIT 1`, other, user); err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}
	snapshot := func(tx pgx.Tx, historical bool) []string {
		t.Helper()
		query := `SELECT (to_jsonb(t)-'state'-'row_version'-'encrypted_secret'-'last_step'-'label')::text
 FROM identity_mfa.totp_factors t ORDER BY tenant_id,user_id,factor_id`
		if historical {
			query = `SELECT to_jsonb(t)::text FROM identity_mfa.totp_factors t
 WHERE state=3 AND label='' ORDER BY tenant_id,user_id,factor_id`
		}
		rows, err := tx.Query(f.ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				t.Fatal(err)
			}
			out = append(out, value)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	before := snapshot(tx, false)
	var after string
	var examined, erased int
	for pageNumber := 0; pageNumber < 27; pageNumber++ {
		page, err := eraseUserAnonymizeTOTPFactorPage(f.ctx, tx, scope, UserAnonymizeTOTPFactorPage{AfterFactorID: after, Limit: 5})
		if err != nil || page.Held || page.Examined != 5 || page.NextFactorID <= after {
			if pageNumber == 26 && err == nil && page.Examined == 0 && !page.More {
				break
			}
			t.Fatal("bounded native page did not preserve ordered traversal", pageNumber, page, err)
		}
		examined += int(page.Examined)
		erased += int(page.Erased)
		after = page.NextFactorID
		if !page.More {
			break
		}
	}
	if examined != 130 || erased != 9 {
		t.Fatal("native traversal did not revoke active/pending material and erase retained labels exactly once", examined, erased)
	}
	if !reflect.DeepEqual(before, snapshot(tx, false)) {
		t.Fatal("cleanup changed same-target retained historical metadata")
	}
	var untouched int
	if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$1
 AND state=2 AND row_version=1 AND encrypted_secret IS NOT NULL AND last_step=1 AND label='synthetic label'`, other).Scan(&untouched); err != nil || untouched != 1 {
		t.Fatal("target page changed another subject's factor material", untouched, err)
	}
	if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$1
 AND state=3 AND row_version=1`, user).Scan(&untouched); err != nil || untouched != 121 {
		t.Fatal("safe retained historical rows were rewritten", untouched, err)
	}
	var remaining, active int
	if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.totp_factors
 WHERE tenant_id='tenant-a' AND user_id=$1 AND (state<>3 OR encrypted_secret IS NOT NULL OR last_step IS NOT NULL OR label<>'')`, user).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("TOTP material survived native pages", remaining, err)
	}
	if err := tx.QueryRow(f.ctx, `SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id=$1`, user).Scan(&active); err != nil || active != 0 {
		t.Fatal("native TOTP revocation did not reduce its actual active-factor count", active, err)
	}
	cleared := snapshot(tx, true)
	page, err := eraseUserAnonymizeTOTPFactorPage(f.ctx, tx, scope, UserAnonymizeTOTPFactorPage{Limit: 64})
	if err != nil || page.Erased != 0 || !reflect.DeepEqual(cleared, snapshot(tx, true)) {
		t.Fatal("replay mutated already-safe retained factors", page, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$1 AND label<>''`, user).Scan(&remaining); err != nil || remaining != 9 {
		t.Fatal("borrowed page escaped caller rollback", remaining, err)
	}
	for _, mode := range []string{"exhausted factor authority", "exhausted material row"} {
		t.Run(mode, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			query := `UPDATE identity_mfa.factor_authorities SET version=18446744073709551615 WHERE tenant_id='tenant-a' AND user_id=$1`
			if mode == "exhausted material row" {
				query = `UPDATE identity_mfa.totp_factors SET row_version=18446744073709551615
 WHERE tenant_id='tenant-a' AND user_id=$1 AND factor_id=(SELECT factor_id FROM identity_mfa.totp_factors
 WHERE tenant_id='tenant-a' AND user_id=$1 AND label<>'' ORDER BY factor_id LIMIT 1)`
			}
			if _, err := tx.Exec(f.ctx, query, user); err != nil {
				t.Fatal(err)
			}
			var cursor string
			if err := tx.QueryRow(f.ctx, `SELECT COALESCE(max(factor_id),'') FROM identity_mfa.totp_factors
 WHERE tenant_id='tenant-a' AND user_id=$1 AND factor_id<(SELECT min(factor_id) FROM identity_mfa.totp_factors
 WHERE tenant_id='tenant-a' AND user_id=$1 AND label<>'')`, user).Scan(&cursor); err != nil {
				t.Fatal(err)
			}
			page, err := eraseUserAnonymizeTOTPFactorPage(f.ctx, tx, scope, UserAnonymizeTOTPFactorPage{AfterFactorID: cursor, Limit: 1})
			if err == nil || page != (UserAnonymizeTOTPFactorPageResult{}) {
				t.Fatal("exhausted native material became a successful erasure page", page, err)
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$1 AND label<>''`, user).Scan(&remaining); err != nil || remaining != 9 {
				t.Fatal("failed native erasure changed durable material", remaining, err)
			}
		})
	}
}
