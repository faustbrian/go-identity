//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// This storage fixture supplies native recovery history, not account cleanup
// admission or authentication. The public consumer requires the kernel's real
// committed generation, frozen contract and live hold in its borrowing Work.
func newUserAnonymizeRecoveryFixture(t *testing.T) (*ssoOIDCJITFactorMigrationFixture, string) {
	t.Helper()
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	f := newSSOOIDCJITFactorMigrationFixture(t, base)
	user, signup := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,1,$2,'identity.password.signup')`, user, signup); err != nil {
		t.Fatal(err)
	}
	const commands = `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed),'hex'),'tenant-a',purpose,decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM (VALUES ('recovery-erasure-enroll','identity.mfa.enable'),('recovery-erasure-active','identity.mfa.recovery-regenerate'),
 ('recovery-erasure-retired','identity.mfa.recovery-regenerate'),('recovery-erasure-consumed','identity.mfa.recovery-use')) q(seed,purpose);
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims WHERE purpose<>'identity.password.signup';`
	if _, err := f.pool.Raw().Exec(f.ctx, commands); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,last_step,
 created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
 VALUES('tenant-a',$1,translate(rtrim(encode(decode(md5('recovery-erasure-enroll'),'hex'),'base64'),'='),'+/','-_'),
 2,1,1,'SHA1',6,30,1,'synthetic issuer',decode('01','hex'),1,decode(md5('recovery-erasure-enroll'),'hex'),'identity.mfa.enable',
 '2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz,'2026-01-01T00:01:00Z'::timestamptz)`, user); err != nil {
		t.Fatal("seed actual native factor lineage", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.recovery_sets
 (tenant_id,user_id,set_id,factor_id,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
 SELECT 'tenant-a',$1,translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_'),
 translate(rtrim(encode(decode(md5('recovery-erasure-enroll'),'hex'),'base64'),'='),'+/','-_'),1,
 CASE WHEN state=1 THEN 1 ELSE 2 END,state,2,1,decode(md5(seed),'hex'),purpose,'2026-01-01T00:00:00Z'::timestamptz
 FROM (VALUES ('recovery-erasure-enroll','identity.mfa.enable',1),('recovery-erasure-active','identity.mfa.recovery-regenerate',2),
 ('recovery-erasure-retired','identity.mfa.recovery-regenerate',3)) q(seed,purpose,state)`, user); err != nil {
		t.Fatal("seed actual native set lineage", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.recovery_codes(tenant_id,set_id,code_index,digest,consumed_command_id,consumed_purpose,consumed_at)
 SELECT tenant_id,set_id,n,sha256(convert_to(set_id||':'||n::text,'UTF8')),
 CASE WHEN n=0 AND state<>1 THEN decode(md5('recovery-erasure-consumed'),'hex') END,
 CASE WHEN n=0 AND state<>1 THEN 'identity.mfa.recovery-use' END,
 CASE WHEN n=0 AND state<>1 THEN '2026-01-01T00:02:00Z'::timestamptz END
 FROM identity_mfa.recovery_sets CROSS JOIN generate_series(0,1) n WHERE user_id=$1`, user); err != nil {
		t.Fatal("seed actual pending, active and retired recovery custody", err)
	}
	return f, user
}

func TestUserAnonymizeRecoveryCodeErasureSchema(t *testing.T) {
	f, user := newUserAnonymizeRecoveryFixture(t)
	installUserAnonymizeRecoverySchema(t, f)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	_, err = tx.Exec(f.ctx, `UPDATE identity_mfa.recovery_codes c SET digest=NULL
 FROM identity_mfa.recovery_sets s WHERE s.tenant_id=c.tenant_id AND s.set_id=c.set_id AND s.state=3`)
	if err != nil {
		t.Fatal("native retired recovery rows cannot yet represent absent credential digest", err)
	}
	var rows, erased, consumed int
	if err := tx.QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE c.digest IS NULL),
 count(*) FILTER(WHERE c.consumed_command_id IS NOT NULL AND c.consumed_purpose='identity.mfa.recovery-use' AND c.consumed_at IS NOT NULL)
 FROM identity_mfa.recovery_codes c JOIN identity_mfa.recovery_sets s USING(tenant_id,set_id) WHERE s.state=3`).Scan(&rows, &erased, &consumed); err != nil || rows != 2 || erased != 2 || consumed != 1 {
		t.Fatal("erased terminal shape lost original code rows or consumption history", rows, erased, consumed, err)
	}
	for _, variant := range []struct {
		name, statement string
	}{
		{"pending absence", `UPDATE identity_mfa.recovery_codes c SET digest=NULL FROM identity_mfa.recovery_sets s WHERE s.tenant_id=c.tenant_id AND s.set_id=c.set_id AND s.state=1`},
		{"active absence", `UPDATE identity_mfa.recovery_codes c SET digest=NULL FROM identity_mfa.recovery_sets s WHERE s.tenant_id=c.tenant_id AND s.set_id=c.set_id AND s.state=2`},
		{"digest restoration", `UPDATE identity_mfa.recovery_codes SET digest=sha256(convert_to(set_id||':'||code_index::text,'UTF8')) WHERE digest IS NULL`},
		{"retired set reactivation", `UPDATE identity_mfa.recovery_sets s SET state=2 WHERE EXISTS(SELECT 1 FROM identity_mfa.recovery_codes c WHERE c.tenant_id=s.tenant_id AND c.set_id=s.set_id AND c.digest IS NULL)`},
		{"consumption history rewrite", `UPDATE identity_mfa.recovery_codes SET consumed_at=consumed_at+interval '1 second' WHERE digest IS NULL AND consumed_at IS NOT NULL`},
		{"code identity rewrite", `UPDATE identity_mfa.recovery_codes SET code_index=2 WHERE digest IS NULL AND code_index=1`},
		{"new absent code", `INSERT INTO identity_mfa.recovery_codes(tenant_id,set_id,code_index,digest) SELECT tenant_id,set_id,2,NULL FROM identity_mfa.recovery_sets WHERE state=3`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			if _, err := tx.Exec(f.ctx, "SAVEPOINT rejected_recovery_erasure_shape"); err != nil {
				t.Fatal(err)
			}
			_, err := tx.Exec(f.ctx, variant.statement)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
				t.Fatal("unsafe erased-digest shape did not fail its native guard", err)
			}
			if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT rejected_recovery_erasure_shape"); err != nil {
				t.Fatal(err)
			}
		})
	}
	// An installed erasure shape must not change existing non-null live burns.
	tag, err := tx.Exec(f.ctx, `UPDATE identity_mfa.recovery_codes c
 SET consumed_command_id=decode(md5('recovery-erasure-consumed'),'hex'),consumed_purpose='identity.mfa.recovery-use',consumed_at=clock_timestamp()
 FROM identity_mfa.recovery_sets s WHERE s.tenant_id=c.tenant_id AND s.set_id=c.set_id
 AND s.state=2 AND c.code_index=1 AND c.consumed_at IS NULL AND c.digest IS NOT NULL`)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("optional schema changed the native non-null active-code burn", err)
	}
	live, err := tx.Query(f.ctx, recoveryRowsSQL, "tenant-a", user)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	actual := 0
	for live.Next() {
		var set, factor, epoch, version, enrollment string
		var key int64
		var count, index int16
		var digest []byte
		var consumed bool
		if err := live.Scan(&set, &factor, &epoch, &version, &key, &count, &index, &digest, &consumed, &enrollment); err != nil || len(digest) != 32 || count != 2 || int(index) != actual || !consumed {
			clear(digest)
			t.Fatal("native active recovery read selected erased custody or changed live history", err)
		}
		clear(digest)
		actual++
	}
	if err := live.Err(); err != nil || actual != 2 {
		t.Fatal("native active reader lost its original complete set", actual, err)
	}
}

func installUserAnonymizeRecoverySchema(t *testing.T, f *ssoOIDCJITFactorMigrationFixture) {
	t.Helper()
	history, err := (UserAnonymizeRecoveryCodeErasureMigrationSource{Base: RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}, Version: 5}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.apply(t, history[len(history)-1])
}

func TestUserAnonymizeRecoverySchemaRejectsPreRelaxedHistory(t *testing.T) {
	f, _ := newUserAnonymizeRecoveryFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE identity_mfa.recovery_codes ALTER COLUMN digest DROP NOT NULL`); err != nil {
		t.Fatal(err)
	}
	_, err := f.pool.Raw().Exec(f.ctx, userAnonymizeRecoveryCodeErasureSQL)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "mfa_recovery_erasure_predecessor" {
		t.Fatal("optional erasure silently adopted unqualified nullable history", err)
	}
}
