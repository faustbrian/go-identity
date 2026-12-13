//go:build integration

package mfapostgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeTOTPStepUpOutputPageQueriesAtScale(t *testing.T) {
	history := UserAnonymizeTOTPVerificationErasureMigrationSource{Base: otpReplacementNativeRemovalHistory(), Version: 11}
	f := newSSOOIDCJITFactorMigrationFixture(t, history)
	if _, err := f.pool.Raw().Exec(f.ctx, replacementOutputOriginsSeedSQL+totpStepUpOutputPageOriginsSeedSQL); err != nil {
		t.Fatal("seed retained native step-up origin query distribution", err)
	}
	for _, target := range []struct {
		name, tenant, user string
		offset, rows       int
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
					origins, err := readUserAnonymizeTOTPStepUpOutputOrigins(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: identity.TenantID(target.tenant), UserID: identity.UserID(target.user)}, cursor, 64)
					elapsed := time.Since(started)
					if err != nil || len(origins) != target.rows {
						t.Fatal("step-up origin query exceeded or lost native proof prefix", len(origins), err)
					}
					if sample != 0 {
						samples = append(samples, elapsed)
						return
					}
					values, oids, formats := privacyTOTPPlanBindings(t, target.tenant, target.user, cursor, int32(65))
					privacyTOTPPlanEvidence(t, f.ctx, tx.Conn().PgConn(), userAnonymizeTOTPStepUpOutputPageSQL, values, oids, formats, target.rows, 65, 65)
				}()
			}
			t.Logf("native step-up origin query: one discarded warmup, three warm client samples=%v; no cold-cache/concurrent-load/production latency claim", samples)
		})
	}
	var engine, columns, indexes string
	var proofs, subjects, hot, disposed int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name='factor_verifications'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename='factor_verifications'),
 (SELECT count(*) FROM identity_mfa.factor_verifications),(SELECT count(*) FROM identity_mfa.factor_authorities),
 (SELECT count(*) FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-hot'),
 (SELECT count(*) FROM identity_mfa.factor_verifications WHERE record IS NULL)`).Scan(&engine, &columns, &indexes, &proofs, &subjects, &hot, &disposed); err != nil || proofs != 12000 || subjects != 6000 || hot != 4800 || disposed == 0 || disposed == proofs {
		t.Fatal("step-up origin fixture differs from declared scale or material states", proofs, subjects, hot, disposed, err)
	}
	t.Logf("engine=%s columns=%s indexes=%s; 12000 proofs, 6000 subjects, 4800 hot-tenant subjects, dense subject 6001 rows; mixed unsigned/disposed records; typed native binds=text,text,text,int4. New query incremental origin-read cost only; one admitted read and at most 64 exact kernel dispatches per page. Real admission and encrypted-output operation cost are separate Reference proof.", engine, columns, indexes)
}

const totpStepUpOutputPageOriginsSeedSQL = `
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed||':stepup'),'hex'),tenant_id,'identity.mfa.totp-verify',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM replacement_origin_seed;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(seed||':stepup'),'hex'),tenant_id,'identity.mfa.totp-verify' FROM replacement_origin_seed;
INSERT INTO identity_mfa.factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
 SELECT translate(rtrim(encode(decode(md5(seed||':stepup'),'hex'),'base64'),'='),'+/','-_'),tenant_id,user_id,
 translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_'),1,7,decode(md5(seed||':stepup'),'hex'),'identity.mfa.totp-verify',decode('01','hex') FROM replacement_origin_seed;
UPDATE identity_mfa.factor_verifications SET record=NULL WHERE get_byte(command_id,0)%2=0;
ANALYZE identity_mfa.factor_verifications;`
