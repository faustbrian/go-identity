//go:build integration

package mfapostgres

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Storage-only query evidence is deliberately separate from the Reference
// journey's genuine delivery, signed proof and protected session authority.
func TestOTPRecoveryRegenerationNativeQueryProfilesPostgres(t *testing.T) {
	base := OTPDisableMigrationSource{Base: otpReplacementNativeRemovalHistory(), Version: 20}
	f := newSSOOIDCJITFactorMigrationFixture(t, base)
	steps, err := (OTPRecoveryRegenerationMigrationSource{Base: base, Version: 26, ValidationVersion: 27}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps[len(steps)-2:] {
		applyOTPReplacementMigration(t, f, step)
	}
	insertOTPReplacementRetainedRows(t, f, true)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	const load = `SET LOCAL statement_timeout='10s';SET LOCAL lock_timeout='250ms';
CREATE TEMP TABLE regeneration_query_seed AS
SELECT n,CASE WHEN n<=43200 THEN 'replacement-rollout-rename' ELSE 'replacement-rollout-remove' END AS owner,
decode(md5('otp-regeneration-query-'||n),'hex') AS id FROM generate_series(1,60000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT id,'tenant-a','identity.mfa.otp-verify',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM regeneration_query_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
SELECT id,'tenant-a','identity.mfa.otp-verify','committed',1,1,decode(repeat('01',16),'hex'),statement_timestamp()+interval '1 minute',statement_timestamp(),statement_timestamp(),statement_timestamp(),1,'committed',decode('01','hex'),statement_timestamp() FROM regeneration_query_seed;
INSERT INTO identity_mfa.otp_factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
SELECT translate(rtrim(encode(s.id,'base64'),'='),'+/','-_'),f.tenant_id,f.user_id,f.factor_id,1,2,s.id,'identity.mfa.otp-verify',decode('01','hex')
FROM regeneration_query_seed s JOIN identity_mfa.otp_factors f ON f.tenant_id='tenant-a' AND f.user_id=s.owner;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
VALUES(decode(md5('otp-regeneration-query-result'),'hex'),'tenant-a','identity.mfa.recovery-regenerate',decode(repeat('01',32),'hex'),1,decode('01','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES(decode(md5('otp-regeneration-query-result'),'hex'),'tenant-a','identity.mfa.recovery-regenerate');
INSERT INTO identity_mfa.recovery_sets(tenant_id,user_id,set_id,factor_id,factor_method,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5('otp-regeneration-query-result'),'hex'),'base64'),'='),'+/','-_'),factor_id,'otp',3,1,2,1,1,decode(md5('otp-regeneration-query-result'),'hex'),'identity.mfa.recovery-regenerate',statement_timestamp() FROM identity_mfa.otp_factors WHERE user_id='replacement-rollout-rename';
INSERT INTO identity_mfa.recovery_codes(tenant_id,set_id,code_index,digest)
SELECT tenant_id,set_id,0,decode(repeat('01',32),'hex') FROM identity_mfa.recovery_sets WHERE created_purpose='identity.mfa.recovery-regenerate';
UPDATE identity_mfa.otp_factor_verifications SET used_command_id=decode(md5('otp-regeneration-query-result'),'hex'),used_purpose='identity.mfa.recovery-regenerate',used_at=statement_timestamp()
WHERE proof_id=translate(rtrim(encode(decode(md5('otp-regeneration-query-1'),'hex'),'base64'),'='),'+/','-_');
ANALYZE identity_mfa.otp_factor_verifications;ANALYZE identity.commands;ANALYZE identity.identity_command_id_claims;ANALYZE identity_mfa.recovery_sets;ANALYZE identity_mfa.recovery_codes;`
	if _, err := tx.Exec(f.ctx, load); err != nil {
		t.Fatal("populate rollback-contained OTP proof history", err)
	}
	var proof, unused, factor, engine, columns, indexes string
	var command []byte
	if err := tx.QueryRow(f.ctx, `SELECT p.proof_id,f.factor_id,version(),decode(md5('otp-regeneration-query-result'),'hex'),
 translate(rtrim(encode(decode(md5('otp-regeneration-query-2'),'hex'),'base64'),'='),'+/','-_'),
 (SELECT string_agg(table_name||'.'||column_name||':'||COALESCE(domain_name,udt_name),',' ORDER BY table_name,ordinal_position) FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name IN('otp_factor_verifications','recovery_sets','recovery_codes')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename IN('otp_factor_verifications','recovery_sets','recovery_codes'))
 FROM identity_mfa.otp_factor_verifications p JOIN identity_mfa.otp_factors f USING(tenant_id,user_id,factor_id)
 WHERE p.used_purpose='identity.mfa.recovery-regenerate'`).Scan(&proof, &factor, &engine, &command, &unused, &columns, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s; 60000 added proof records, selected subject=43200, other subject=16800; columns=%s; indexes=%s", engine, columns, indexes)
	t.Log("43200 proofs model ninety days at the fixture's five actions per fifteen-minute subject quota; this is a synthetic skew envelope, not production volume evidence. Native SQL/binary bindings are used; four savepoint-contained samples and an instrumented plan per case. No cold-cache, concurrency or production-latency claim. New OTP selection shares the existing TOTP query shapes and adds no round trip; no predecessor OTP regeneration workflow exists.")
	lock := factorVerificationUseProjectionSQL + "identity_mfa.otp_factor_verifications" + factorVerificationUsePredicateSQL
	history := recoveryRegenerationHistoryProjectionSQL + "identity_mfa.otp_factor_verifications" + recoveryRegenerationHistoryPredicateSQL
	missing := make([]byte, 16)
	missing[0] = 42
	for _, test := range []struct {
		name, sql string
		args      []any
		rows      int
		write     bool
	}{
		{"proof-lock", lock, []any{"tenant-a", "replacement-rollout-rename", proof, factor, "1", "2"}, 1, false},
		{"foreign-proof", lock, []any{"absent-tenant", "replacement-rollout-rename", proof, factor, "1", "2"}, 0, false},
		{"proof-use", "UPDATE identity_mfa.otp_factor_verifications" + factorVerificationUseUpdateSQL, []any{"tenant-a", "replacement-rollout-rename", unused, command, "identity.mfa.recovery-regenerate", time.Now().UTC()}, 1, true},
		{"absent-proof-use", "UPDATE identity_mfa.otp_factor_verifications" + factorVerificationUseUpdateSQL, []any{"tenant-a", "replacement-rollout-rename", base64.RawURLEncoding.EncodeToString(missing), command, "identity.mfa.recovery-regenerate", time.Now().UTC()}, 0, true},
		{"committed-history", history, []any{"tenant-a", "replacement-rollout-rename", command, "identity.mfa.recovery-regenerate"}, 1, false},
		{"absent-history", history, []any{"tenant-a", "replacement-rollout-rename", missing, "identity.mfa.recovery-regenerate"}, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) { measureOTPRegenerationSQL(t, f, tx, test.sql, test.args, test.rows, test.write) })
	}
}

func measureOTPRegenerationSQL(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, tx pgx.Tx, sql string, args []any, rows int, write bool) {
	t.Helper()
	values, oids, formats := trustedDeviceIssueBinaryBindings(t, args)
	var samples [4]time.Duration
	for i := range samples {
		attempt, err := tx.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		result := attempt.Conn().PgConn().ExecParams(f.ctx, sql, values, oids, formats, nil).Read()
		samples[i] = time.Since(started)
		if result.Err != nil || write && result.CommandTag.RowsAffected() != int64(rows) || !write && len(result.Rows) != rows {
			t.Fatal("actual native binding result changed", result.Err)
		}
		if err := attempt.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	planTx, err := tx.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer planTx.Rollback(f.ctx)
	result := planTx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, values, oids, formats, nil).Read()
	if result.Err != nil || len(result.Rows) != 1 {
		t.Fatal("native OTP query plan unavailable", result.Err)
	}
	t.Logf("SQL=%s; actual native Work parameter OIDs=%v; samples=%v; plan=%s", sql, oids, samples, result.Rows[0][0])
}
