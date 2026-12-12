//go:build integration

package mfapostgres

import (
	"context"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeRecoveryPageStorage(t *testing.T) {
	f, user := newUserAnonymizeRecoveryFixture(t)
	installUserAnonymizeRecoverySchema(t, f)
	other, signup := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,1,$2,'identity.password.signup')`, other, signup); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed),'hex'),'tenant-a',purpose,decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM (VALUES ('recovery-erasure-other','identity.mfa.enable'),('recovery-erasure-other-retired','identity.mfa.recovery-regenerate')) q(seed,purpose);
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(seed),'hex'),'tenant-a',purpose FROM (VALUES ('recovery-erasure-other','identity.mfa.enable'),
 ('recovery-erasure-other-retired','identity.mfa.recovery-regenerate')) q(seed,purpose)`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,last_step,
 created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 SELECT tenant_id,$1,translate(rtrim(encode(decode(md5('recovery-erasure-other'),'hex'),'base64'),'='),'+/','-_'),
 state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,last_step,
 decode(md5('recovery-erasure-other'),'hex'),created_purpose,created_at,enrollment_expires_at,confirmed_at
 FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$2`, other, user); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.recovery_sets
 (tenant_id,user_id,set_id,factor_id,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
 SELECT tenant_id,user_id,factor_id,factor_id,1,2,2,2,1,created_command_id,created_purpose,created_at
 FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$1`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.recovery_codes(tenant_id,set_id,code_index,digest)
 SELECT tenant_id,set_id,n,sha256(convert_to(set_id||':'||n::text,'UTF8')) FROM identity_mfa.recovery_sets
 CROSS JOIN generate_series(0,1) n WHERE tenant_id='tenant-a' AND user_id=$1`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.recovery_sets
 (tenant_id,user_id,set_id,factor_id,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5('recovery-erasure-other-retired'),'hex'),'base64'),'='),'+/','-_'),
 factor_id,2,3,3,2,1,decode(md5('recovery-erasure-other-retired'),'hex'),'identity.mfa.recovery-regenerate',created_at
 FROM identity_mfa.recovery_sets WHERE tenant_id='tenant-a' AND user_id=$1 AND state=2`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.recovery_codes(tenant_id,set_id,code_index,digest)
 SELECT tenant_id,set_id,n,sha256(convert_to(set_id||':'||n::text,'UTF8')) FROM identity_mfa.recovery_sets
 CROSS JOIN generate_series(0,1) n WHERE tenant_id='tenant-a' AND user_id=$1 AND state=3`, other); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	snapshot := func(query string) []string {
		t.Helper()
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
	const setHistory = `SELECT (to_jsonb(s)-'state'-'row_version')::text FROM identity_mfa.recovery_sets s ORDER BY tenant_id,set_id`
	const codeHistory = `SELECT (to_jsonb(c)-'digest')::text FROM identity_mfa.recovery_codes c ORDER BY tenant_id,set_id,code_index`
	const factorHistory = `SELECT to_jsonb(t)::text FROM identity_mfa.totp_factors t ORDER BY tenant_id,factor_id`
	beforeSets, beforeCodes, beforeFactors := snapshot(setHistory), snapshot(codeHistory), snapshot(factorHistory)
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}
	var cursor string
	var examined, retired, erased int
	for pageNumber := 0; pageNumber < 3; pageNumber++ {
		page, err := eraseUserAnonymizeRecoveryPage(f.ctx, tx, scope, UserAnonymizeRecoveryPage{AfterSetID: cursor})
		if err != nil || page.Held || page.Examined != 1 || page.NextSetID <= cursor || page.More != (pageNumber < 2) {
			t.Fatal("native recovery page lost exact ordered set scope", pageNumber, page, err)
		}
		examined += int(page.Examined)
		erased += int(page.ErasedCodes)
		if page.Retired {
			retired++
		}
		cursor = page.NextSetID
	}
	if examined != 3 || retired != 2 || erased != 6 {
		t.Fatal("recovery custody was truncated, skipped or erased twice", examined, retired, erased)
	}
	if !reflect.DeepEqual(beforeSets, snapshot(setHistory)) || !reflect.DeepEqual(beforeCodes, snapshot(codeHistory)) || !reflect.DeepEqual(beforeFactors, snapshot(factorHistory)) {
		t.Fatal("recovery erasure changed immutable set/code lineage, burn history or factor material")
	}
	var version string
	var active, count, material, bad, consumed int
	if err := tx.QueryRow(f.ctx, `SELECT version::text,active_factors FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id=$1`, user).Scan(&version, &active); err != nil || version != "10" || active != 1 {
		t.Fatal("recovery-only erasure changed enrolled-factor count or lost native generation fencing", version, active, err)
	}
	if err := tx.QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE c.digest IS NOT NULL),
 count(*) FILTER(WHERE s.state<>3),count(*) FILTER(WHERE c.consumed_at IS NOT NULL)
 FROM identity_mfa.recovery_codes c JOIN identity_mfa.recovery_sets s USING(tenant_id,set_id)
 WHERE s.tenant_id='tenant-a' AND s.user_id=$1`, user).Scan(&count, &material, &bad, &consumed); err != nil || count != 6 || material != 0 || bad != 0 || consumed != 2 {
		t.Fatal("recovery erasure lost rows, retained credentials or fabricated burns", count, material, bad, consumed, err)
	}
	// These are the retained lineage/count inputs used by the existing native
	// enable, regeneration and replacement recovery participants. Actual public
	// command recovery belongs to the genuine Reference producer witness.
	if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.recovery_sets s WHERE s.tenant_id='tenant-a' AND s.user_id=$1
 AND s.code_count=(SELECT count(*) FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id)`, user).Scan(&count); err != nil || count != 3 {
		t.Fatal("retained proof-free recovery cardinality was broken", count, err)
	}
	if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.recovery_codes c JOIN identity_mfa.recovery_sets s USING(tenant_id,set_id)
	 WHERE s.tenant_id='tenant-a' AND s.user_id=$1 AND ((s.state=2 AND s.row_version=2) OR (s.state=3 AND s.row_version=3)) AND c.digest IS NOT NULL`, other).Scan(&count); err != nil || count != 4 {
		t.Fatal("target recovery erasure changed unrelated active or retired custody", count, err)
	}
	replay, err := eraseUserAnonymizeRecoveryPage(f.ctx, tx, scope, UserAnonymizeRecoveryPage{})
	if err != nil || replay.Examined != 1 || replay.ErasedCodes != 0 || replay.Retired {
		t.Fatal("exact retry changed already-erased recovery history", replay, err)
	}
	if err := tx.QueryRow(f.ctx, `SELECT version::text FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id=$1`, user).Scan(&version); err != nil || version != "10" {
		t.Fatal("safe retry advanced recovery authority again", version, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.recovery_codes c JOIN identity_mfa.recovery_sets s USING(tenant_id,set_id)
 WHERE s.tenant_id='tenant-a' AND s.user_id=$1 AND c.digest IS NOT NULL`, user).Scan(&count); err != nil || count != 6 {
		t.Fatal("borrowed erasure escaped caller rollback", count, err)
	}
	for _, variant := range []struct {
		name, statement string
	}{
		{"exhausted factor authority", `UPDATE identity_mfa.factor_authorities SET version=18446744073709551615 WHERE tenant_id='tenant-a' AND user_id=$1`},
		{"exhausted set version", `UPDATE identity_mfa.recovery_sets SET row_version=18446744073709551615 WHERE tenant_id='tenant-a' AND user_id=$1`},
		{"incomplete retained set", `UPDATE identity_mfa.recovery_sets SET code_count=3 WHERE tenant_id='tenant-a' AND user_id=$1`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(f.ctx, variant.statement, user); err != nil {
				t.Fatal(err)
			}
			if got, err := eraseUserAnonymizeRecoveryPage(f.ctx, tx, scope, UserAnonymizeRecoveryPage{}); err == nil || got != (UserAnonymizeRecoveryPageResult{}) {
				t.Fatal("unprovable native set became a successful erasure page", got, err)
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUserAnonymizeRecoveryRequiresInstalledErasureShape(t *testing.T) {
	f, user := newUserAnonymizeRecoveryFixture(t)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	got, err := eraseUserAnonymizeRecoveryPage(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}, UserAnonymizeRecoveryPage{})
	if err == nil || got != (UserAnonymizeRecoveryPageResult{}) {
		t.Fatal("runtime silently selected absent optional erasure schema", got, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
}
