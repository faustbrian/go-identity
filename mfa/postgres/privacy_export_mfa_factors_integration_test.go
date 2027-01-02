//go:build integration

package mfapostgres

import (
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgtype"
)

// The factors projection runs against the real schema before and after the
// label storage. One account holding a TOTP factor, a retired OTP factor and
// a confirmed key exports exactly those three, with the labels their columns
// hold (empty where a column is absent), and none of another account's
// factors; a removed key leaves only its reference and exports nothing. No
// credential material is selected.
func TestPrivacyMFAFactorsExportProjectionPostgres(t *testing.T) {
	f := newSecurityKeyRemovalFixture(t, false)
	f.addConfirmedTOTP(t)
	installSecurityKeyDisableStorage(t, f.ctx, f.pool)
	// A retired OTP factor on the account, and another account holding a
	// TOTP and an OTP factor of its own.
	for _, sql := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','export-other','active',1)`,
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5('export-'||k),'hex'),'tenant-a',p,decode(repeat('01',32),'hex'),1,decode('01','hex') FROM (VALUES('signup','identity.password.signup'),('otp-a','identity.mfa.enable'),('otp-b','identity.mfa.enable'),('totp-b','identity.mfa.enable')) v(k,p)`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5('export-'||k),'hex'),'tenant-a',p FROM (VALUES('signup','identity.password.signup'),('otp-a','identity.mfa.enable'),('otp-b','identity.mfa.enable'),('totp-b','identity.mfa.enable')) v(k,p)`,
		`INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES('tenant-a','export-other',3,1,decode(md5('export-signup'),'hex'),'identity.password.signup')`,
		`INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT 'tenant-a',u,translate(rtrim(encode(decode(md5('export-'||k),'hex'),'base64'),'='),'+/','-_'),3,1,2,'email',decode(md5('export-'||k),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z'
 FROM (VALUES('user-a','otp-a'),('export-other','otp-b')) v(u,k)`,
		`INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 VALUES('tenant-a','export-other',translate(rtrim(encode(decode(md5('export-totp-b'),'hex'),'base64'),'='),'+/','-_'),2,1,1,'SHA1',6,30,0,'Example',decode('01','hex'),decode(md5('export-totp-b'),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z','2026-01-01T00:01:00Z')`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, sql); err != nil {
			t.Fatal("seed", err)
		}
	}
	var otherIDs []string
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT factor_id FROM identity_mfa.factor_references WHERE tenant_id='tenant-a' AND user_id='export-other'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil {
			t.Fatal("scan")
		}
		otherIDs = append(otherIDs, id)
	}
	rows.Close()
	if len(otherIDs) != 2 {
		t.Fatal("the other account's factors were not seeded", otherIDs)
	}
	project := func(name string) []map[string]string {
		t.Helper()
		rows, err := f.pool.Raw().Query(f.ctx, privacyMFAFactorsExportProjection(true, true), "tenant-a", "user-a", int32(privacyTOTPExportMaximumRows+1))
		if err != nil {
			t.Fatal(name, err)
		}
		defer rows.Close()
		var selected []privacyMFAFactorsExportRow
		for rows.Next() {
			var row privacyMFAFactorsExportRow
			var created *time.Time
			if err := rows.Scan(&row.referenceID, &row.referenceMethod, &row.factorID, &row.method, &created, &row.label); err != nil {
				t.Fatal(name, err)
			}
			if created != nil {
				row.createdAt = pgtype.Timestamptz{Time: *created, Valid: true}
			}
			selected = append(selected, row)
		}
		if rows.Err() != nil {
			t.Fatal(name, rows.Err())
		}
		content, _, err := encodePrivacyMFAFactorsExport(selected, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		var out []map[string]string
		if content != nil && json.Unmarshal(content, &out) != nil {
			t.Fatal(name, "unreadable content")
		}
		return out
	}
	kinds := func(rows []map[string]string) map[string]string {
		out := map[string]string{}
		for _, row := range rows {
			if len(row) != 4 || row["id"] == "" || row["created_at"] == "" {
				t.Fatal("an exported factor lacks its fields", row)
			}
			for _, other := range otherIDs {
				if row["id"] == other {
					t.Fatal("another account's factor was exported", row)
				}
			}
			if _, seen := out[row["kind"]]; seen {
				t.Fatal("a kind was exported twice", row)
			}
			out[row["kind"]] = row["label"]
		}
		return out
	}
	if got := kinds(project("before labels")); len(got) != 3 || got["totp"] != "" || got["otp"] != "" || got["security-key"] != "" {
		t.Fatal("the account's three factors are not exactly exported with empty labels before the label storage", got)
	}
	for _, sql := range []string{securityKeyLabelExpandSQL, securityKeyLabelValidateSQL} {
		if err := applySecurityKeyDisableStep(t, f.ctx, f.pool, sql); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.security_key_factors SET label='Work key' WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
		t.Fatal(err)
	}
	// This fixture installs no TOTP or OTP management, so those factors have
	// no label column and export an empty label beside the key's.
	if got := kinds(project("labelled")); len(got) != 3 || got["totp"] != "" || got["otp"] != "" || got["security-key"] != "Work key" {
		t.Fatal("the labels are not exported where their columns exist", got)
	}
	live := f.proof(t, "export-remove", f.target, 1)
	if out, err := f.remove(t, "export-remove", f.target, 2, live); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("remove", err)
	}
	if got := kinds(project("removed")); len(got) != 2 || got["totp"] != "" || got["otp"] != "" {
		t.Fatal("a removed key's bare reference was exported or refused", got)
	}
}

// With TOTP and OTP management installed and no security-key storage, the
// projection exports the account's TOTP and OTP factors with the labels
// their holder gave them, and none of another account's.
func TestPrivacyMFAFactorsExportManagedLabelsPostgres(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeOTPFactorHistory())
	for _, sql := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','label-target','active',1),('tenant-a','label-other','active',1)`,
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5('label-'||k),'hex'),'tenant-a',p,decode(repeat('01',32),'hex'),1,decode('01','hex') FROM (VALUES('signup-t','identity.password.signup'),('signup-o','identity.password.signup'),('totp','identity.mfa.enable'),('otp','identity.mfa.enable'),('other','identity.mfa.enable')) v(k,p)`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5('label-'||k),'hex'),'tenant-a',p FROM (VALUES('signup-t','identity.password.signup'),('signup-o','identity.password.signup'),('totp','identity.mfa.enable'),('otp','identity.mfa.enable'),('other','identity.mfa.enable')) v(k,p)`,
		`INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a','label-target',3,1,decode(md5('label-signup-t'),'hex'),'identity.password.signup'),('tenant-a','label-other',3,1,decode(md5('label-signup-o'),'hex'),'identity.password.signup')`,
		`INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,label,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 SELECT 'tenant-a',u,translate(rtrim(encode(decode(md5('label-'||k),'hex'),'base64'),'='),'+/','-_'),2,1,1,'SHA1',6,30,0,'Example',decode('01','hex'),l,decode(md5('label-'||k),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z','2026-01-01T00:01:00Z'
 FROM (VALUES('label-target','totp','Phone app'),('label-other','other','Other phone')) v(u,k,l)`,
		`INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,label,created_command_id,created_purpose,created_at,enrollment_expires_at)
 VALUES('tenant-a','label-target',translate(rtrim(encode(decode(md5('label-otp'),'hex'),'base64'),'='),'+/','-_'),3,1,2,'email','Old inbox',decode(md5('label-otp'),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z')`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, sql); err != nil {
			t.Fatal("seed", err)
		}
	}
	var otp, keys, confirmed bool
	if err := f.pool.Raw().QueryRow(f.ctx, privacyMFAFactorsExportStorageSQL).Scan(&otp, &keys, &confirmed); err != nil || !otp || keys || confirmed {
		t.Fatal("the fixture's storage is not TOTP and OTP without security keys", otp, keys, err)
	}
	rows, err := f.pool.Raw().Query(f.ctx, privacyMFAFactorsExportProjection(otp, keys), "tenant-a", "label-target", int32(privacyTOTPExportMaximumRows+1))
	if err != nil {
		t.Fatal(err)
	}
	var selected []privacyMFAFactorsExportRow
	for rows.Next() {
		var row privacyMFAFactorsExportRow
		var created *time.Time
		if err := rows.Scan(&row.referenceID, &row.referenceMethod, &row.factorID, &row.method, &created, &row.label); err != nil {
			t.Fatal(err)
		}
		if created != nil {
			row.createdAt = pgtype.Timestamptz{Time: *created, Valid: true}
		}
		selected = append(selected, row)
	}
	rows.Close()
	content, n, err := encodePrivacyMFAFactorsExport(selected, nil)
	var out []map[string]string
	if err != nil || n != 2 || json.Unmarshal(content, &out) != nil {
		t.Fatal("the managed factors were not exported", err, n)
	}
	labels := map[string]string{}
	for _, row := range out {
		labels[row["kind"]] = row["label"]
	}
	if len(labels) != 2 || labels["totp"] != "Phone app" || labels["otp"] != "Old inbox" {
		t.Fatal("the managed labels were not exported exactly", labels)
	}
}

// On a database holding only TOTP and factor-reference storage, the
// projection over every method's table cannot run, so export admission
// failed; the storage probe reports neither OTP nor security-key storage and
// the projection over installed storage exports the account's TOTP factor.
func TestPrivacyMFAFactorsExportTOTPOnlyStoragePostgres(t *testing.T) {
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	f := newSSOOIDCJITFactorMigrationFixture(t, FactorReferenceMigrationSource{Base: base, Version: 13})
	for _, sql := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','totp-only','active',1)`,
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5('totp-only-'||k),'hex'),'tenant-a',p,decode(repeat('01',32),'hex'),1,decode('01','hex') FROM (VALUES('signup','identity.password.signup'),('totp','identity.mfa.enable')) v(k,p)`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5('totp-only-'||k),'hex'),'tenant-a',p FROM (VALUES('signup','identity.password.signup'),('totp','identity.mfa.enable')) v(k,p)`,
		`INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES('tenant-a','totp-only',3,1,decode(md5('totp-only-signup'),'hex'),'identity.password.signup')`,
		`INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 VALUES('tenant-a','totp-only',translate(rtrim(encode(decode(md5('totp-only-totp'),'hex'),'base64'),'='),'+/','-_'),2,1,1,'SHA1',6,30,0,'Example',decode('01','hex'),decode(md5('totp-only-totp'),'hex'),'identity.mfa.enable','2026-01-01T00:00:00Z','2026-01-01T00:05:00Z','2026-01-01T00:01:00Z')`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, sql); err != nil {
			t.Fatal("seed", err)
		}
	}
	args := []any{"tenant-a", "totp-only", int32(privacyTOTPExportMaximumRows + 1)}
	if rows, err := f.pool.Raw().Query(f.ctx, privacyMFAFactorsExportProjectionSQL, args...); err == nil {
		rows.Close()
		if rows.Err() == nil {
			t.Fatal("the projection over every method's table ran without their storage")
		}
	}
	var otp, keys, confirmed bool
	if err := f.pool.Raw().QueryRow(f.ctx, privacyMFAFactorsExportStorageSQL).Scan(&otp, &keys, &confirmed); err != nil || otp || keys || confirmed {
		t.Fatal("the storage probe did not report TOTP-only storage", otp, keys, err)
	}
	rows, err := f.pool.Raw().Query(f.ctx, privacyMFAFactorsExportProjection(otp, keys), args...)
	if err != nil {
		t.Fatal(err)
	}
	var selected []privacyMFAFactorsExportRow
	for rows.Next() {
		var row privacyMFAFactorsExportRow
		var created *time.Time
		if err := rows.Scan(&row.referenceID, &row.referenceMethod, &row.factorID, &row.method, &created, &row.label); err != nil {
			t.Fatal(err)
		}
		if created != nil {
			row.createdAt = pgtype.Timestamptz{Time: *created, Valid: true}
		}
		selected = append(selected, row)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	content, n, err := encodePrivacyMFAFactorsExport(selected, nil)
	var out []map[string]string
	if err != nil || n != 1 || json.Unmarshal(content, &out) != nil || len(out) != 1 || out[0]["kind"] != "totp" || out[0]["label"] != "" {
		t.Fatal("the TOTP-only account's factor was not exported", err, n, string(content))
	}
}
