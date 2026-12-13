//go:build integration

package mfapostgres

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserAnonymizeTOTPVerificationQueriesAtScale(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, userAnonymizeTOTPVerificationHistory())
	// Retained disposed history is a storage/query seam, not an authentication
	// or admission fixture. Fresh signed-material validation has its own witness.
	const cohort = `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN n<=4800 THEN 'tenant-hot' ELSE 'tenant-'||(n%8)::text END,
 'verification-plan-user-'||n::text,'active',1 FROM generate_series(1,6000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'verification-plan-user-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':signup'),'hex'),tenant_id,'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'verification-plan-user-%';
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 SELECT tenant_id,user_id,7,0,decode(md5(tenant_id||':'||user_id||':signup'),'hex'),'identity.password.signup'
 FROM identity.users WHERE user_id LIKE 'verification-plan-user-%';
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(tenant_id||':'||user_id||':enroll'),'hex'),tenant_id,'identity.mfa.enable',
 decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users WHERE user_id LIKE 'verification-plan-user-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(tenant_id||':'||user_id||':enroll'),'hex'),tenant_id,'identity.mfa.enable'
 FROM identity.users WHERE user_id LIKE 'verification-plan-user-%';
INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,
 created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(tenant_id||':'||user_id||':enroll'),'hex'),'base64'),'='),'+/','-_'),
 3,1,1,'SHA1',6,30,1,'synthetic issuer',decode(md5(tenant_id||':'||user_id||':enroll'),'hex'),'identity.mfa.enable',
 '2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz
 FROM identity.users WHERE user_id LIKE 'verification-plan-user-%';
CREATE TEMP TABLE anonymize_verification_plan_seed AS
 SELECT tenant_id,user_id,tenant_id||':'||user_id||':base' seed FROM identity.users WHERE user_id LIKE 'verification-plan-user-%'
 UNION ALL SELECT 'tenant-hot','verification-plan-user-1','dense-proof-history:'||n::text FROM generate_series(1,6000) n;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.mfa.totp-verify',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM anonymize_verification_plan_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(seed),'hex'),tenant_id,'identity.mfa.totp-verify' FROM anonymize_verification_plan_seed;
UPDATE identity.commands SET state='committed',generation=1,attempt=1,lease_owner=decode(repeat('01',16),'hex'),
 lease_until=now(),heartbeat_at=now(),created_at=now(),updated_at=now(),result_version=1,terminal_class='committed',
 result=decode('01','hex'),terminal_at=now() WHERE purpose='identity.mfa.totp-verify';
INSERT INTO identity_mfa.factor_verifications
 (proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
 SELECT translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_'),tenant_id,user_id,
 translate(rtrim(encode(decode(md5(tenant_id||':'||user_id||':enroll'),'hex'),'base64'),'='),'+/','-_'),
 1,7,decode(md5(seed),'hex'),'identity.mfa.totp-verify',decode('01','hex') FROM anonymize_verification_plan_seed;
UPDATE identity_mfa.factor_verifications SET record=NULL;
ANALYZE identity_mfa.factor_verifications; ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims;`
	if _, err := f.pool.Raw().Exec(f.ctx, cohort); err != nil {
		t.Fatal("seed actual native verification subject-index distribution", err)
	}
	var engine, columns, indexes string
	var subjects, proofs, hot int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='factor_verifications'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename='factor_verifications'),
 (SELECT count(*) FROM identity_mfa.factor_authorities),(SELECT count(*) FROM identity_mfa.factor_verifications),
 (SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-hot')`).Scan(&engine, &columns, &indexes, &subjects, &proofs, &hot); err != nil || subjects != 6000 || proofs != 12000 || hot != 4800 {
		t.Fatal("native verification query distribution differs from declared scale", subjects, proofs, hot, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s subjects=%d proofs=%d hot-tenant-subjects=%d; dense subject has 6001 disposed originals", engine, columns, indexes, subjects, proofs, hot)
	t.Log("Insert-only isolated retained-history distribution, normal planner, no concurrent-load/cold-cache/production latency claim. One warmup discarded and three warm client samples include native page, canonical metadata and original-journal checks; begin/rollback and diagnostics excluded. Actual authentication/admission and signed-material disposal are separate tests.")
	for _, target := range []struct {
		name, tenant, user string
		offset             int
		rows, examined     int
	}{
		{"dense-first", "tenant-hot", "verification-plan-user-1", -1, 65, 64},
		{"dense-middle", "tenant-hot", "verification-plan-user-1", 3000, 65, 64},
		{"dense-last", "tenant-hot", "verification-plan-user-1", 5999, 1, 1},
		{"dense-empty-tail", "tenant-hot", "verification-plan-user-1", 6000, 0, 0},
		{"hot-sparse", "tenant-hot", "verification-plan-user-2", -1, 1, 1},
		{"cold-sparse", "tenant-1", "verification-plan-user-4801", -1, 1, 1},
		{"no-match", "tenant-hot", "verification-plan-user-absent", -1, 0, 0},
	} {
		t.Run(target.name, func(t *testing.T) {
			cursor := ""
			if target.offset >= 0 {
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT proof_id FROM identity_mfa.factor_verifications WHERE tenant_id=$1 AND user_id=$2 ORDER BY proof_id OFFSET $3 LIMIT 1`, target.tenant, target.user, target.offset).Scan(&cursor); err != nil {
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
					page, err := eraseUserAnonymizeTOTPVerificationPage(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: identity.TenantID(target.tenant), UserID: identity.UserID(target.user)}, UserAnonymizeTOTPVerificationPage{Limit: 64, AfterProofID: cursor}, userAnonymizeTOTPVerificationKeys())
					elapsed := time.Since(started)
					if err != nil || int(page.Examined) != target.examined || page.Erased != 0 || page.More != (target.rows == 65) {
						t.Fatal("native measured page changed retained history, scope or traversal", page, err)
					}
					if sample != 0 {
						samples = append(samples, elapsed)
						return
					}
					values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user, cursor, int32(65))
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeTOTPVerificationPageSQL, values, oids, formats, target.rows, 65, 65)
					if target.examined > 0 {
						values, oids, formats = privacyTOTPPlanBindings(t, target.tenant, target.user, page.NextProofID)
						privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeTOTPVerificationEraseSQL, values, oids, formats, 0, 1, 1)
					}
				}()
			}
			t.Logf("borrowed native verification page warm client samples=%v; no material writes to disposed history", samples)
		})
	}
	t.Run("live-page-and-proof-points", func(t *testing.T) {
		proveUserAnonymizeTOTPVerificationLiveQueryCost(t, f)
	})
}

func proveUserAnonymizeTOTPVerificationLiveQueryCost(t *testing.T, f *ssoOIDCJITFactorMigrationFixture) {
	t.Helper()
	user, signup := f.prepare(t, "identity.password.signup")
	var ids []string
	for i := 0; i < 64; i++ {
		ids = append(ids, insertUserAnonymizeTOTPVerification(t, f, user, signup))
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE identity_mfa.factor_verifications; ANALYZE identity.commands; ANALYZE identity.identity_command_id_claims`); err != nil {
		t.Fatal(err)
	}
	t.Log("Added 64 independently signed live originals in a separate native subject: total 12,064 proof rows and 6,001 subjects. Warm samples include full 64-signature validation and actual guarded material writes; original rows restored by rollback after every sample. These are isolated incremental costs, not production throughput or contention estimates.")
	proofSQL := factorVerificationSourceProjectionSQL + "identity_mfa.factor_verifications" + factorVerificationSourcePredicateSQL
	raw, _ := base64.RawURLEncoding.DecodeString(ids[0])
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	missingRaw, _ := base64.RawURLEncoding.DecodeString(string(missing))
	var samples []time.Duration
	for sample := 0; sample < 4; sample++ {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='250ms'; SAVEPOINT original_live_page`); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			page, err := eraseUserAnonymizeTOTPVerificationPage(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: identity.UserID(user)}, UserAnonymizeTOTPVerificationPage{Limit: 64}, userAnonymizeTOTPVerificationKeys())
			elapsed := time.Since(started)
			if err != nil || page.Examined != 64 || page.Erased != 64 || page.More {
				t.Fatal("measured live page did not validate and dispose exactly its admitted bound", err)
			}
			if sample != 0 {
				samples = append(samples, elapsed)
				return
			}
			if _, err := tx.Exec(f.ctx, "ROLLBACK TO SAVEPOINT original_live_page"); err != nil {
				t.Fatal(err)
			}
			values, oids, formats := privacyTOTPPlanBindings(t, "tenant-a", user, "", int32(65))
			privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeTOTPVerificationPageSQL, values, oids, formats, 64, 65, 65)
			for _, point := range []struct {
				name, query string
				args        []any
				rows        int
			}{
				{"live fresh source", proofSQL, []any{ids[0], raw, "identity.mfa.totp-verify"}, 1},
				{"live recovery", activeStepUpRecoverySQL, []any{"tenant-a", user, ids[0], ids[0], raw}, 1},
				{"foreign subject recovery", activeStepUpRecoverySQL, []any{"tenant-a", "foreign-subject", ids[0], ids[0], raw}, 0},
				{"foreign tenant recovery", activeStepUpRecoverySQL, []any{"tenant-foreign", user, ids[0], ids[0], raw}, 0},
				{"absent fresh source", proofSQL, []any{string(missing), missingRaw, "identity.mfa.totp-verify"}, 0},
				{"absent recovery", activeStepUpRecoverySQL, []any{"tenant-a", user, string(missing), ids[0], missingRaw}, 0},
			} {
				t.Log(point.name)
				values, oids, formats = userAnonymizeTOTPVerificationPointBindings(t, point.args...)
				t.Logf("native binding OIDs=%v formats=%v; values withheld", oids, formats)
				privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), point.query, values, oids, formats, point.rows, 1, 1)
				var pointSamples []time.Duration
				for repetition := 0; repetition < 3; repetition++ {
					started := time.Now()
					result := tx.Conn().PgConn().ExecParams(f.ctx, point.query, values, oids, formats, nil).Read()
					pointSamples = append(pointSamples, time.Since(started))
					if result.Err != nil || len(result.Rows) != point.rows {
						t.Fatal("native point-query result changed during measurement", result.Err)
					}
					for _, row := range result.Rows {
						for _, cell := range row {
							clear(cell)
						}
					}
				}
				t.Logf("native point statement warm client samples=%v; connection acquisition and record decoding excluded", pointSamples)
			}
			values, oids, formats = privacyTOTPPlanBindings(t, "tenant-a", user, ids[0])
			privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeTOTPVerificationEraseSQL, values, oids, formats, 0, 1, 1)
			values, oids, formats = userAnonymizeTOTPVerificationPointBindings(t, ids[0], raw, "identity.mfa.totp-verify")
			privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), proofSQL, values, oids, formats, 0, 1, 1)
			values, oids, formats = userAnonymizeTOTPVerificationPointBindings(t, "tenant-a", user, ids[0], ids[0], raw)
			privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), activeStepUpRecoverySQL, values, oids, formats, 1, 1, 1)
		}()
	}
	t.Logf("64-live-original validation/guarded-erasure warm client samples=%v; original bytes restored by caller rollback", samples)
}

func userAnonymizeTOTPVerificationPointBindings(t *testing.T, args ...any) ([][]byte, []uint32, []int16) {
	t.Helper()
	codecs := pgtype.NewMap()
	values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
	for i, arg := range args {
		switch arg.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case []byte:
			oids[i] = pgtype.ByteaOID
		default:
			t.Fatal("unexpected native point-query binding")
		}
		formats[i] = pgtype.BinaryFormatCode
		var err error
		values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
		if err != nil {
			t.Fatal("encode native text/bytea point-query binding", err)
		}
	}
	return values, oids, formats
}
