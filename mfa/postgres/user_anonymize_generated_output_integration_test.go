//go:build integration

package mfapostgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// These native storage/query tests do not invent committed enrollment output.
// The Reference consumer supplies genuine original output and recovery proof.
func TestUserAnonymizeGeneratedOutputOriginQueriesAtScale(t *testing.T) {
	// This real history deliberately predates both replacement installations.
	f := newSSOOIDCJITFactorMigrationFixture(t, otpReplacementNativeRemovalHistory())
	if _, err := f.pool.Raw().Exec(f.ctx, replacementOutputOriginsSeedSQL+generatedOutputRecoveryOriginsSeedSQL); err != nil {
		t.Fatal("seed retained native creation origins without replacement columns", err)
	}
	for _, method := range []struct{ name, query, table, column, purpose string }{
		{"totp", userAnonymizeTOTPEnrollmentOutputPageSQL, "identity_mfa.totp_factors", "factor_id", "identity.mfa.enable"},
		{"otp", userAnonymizeOTPEnrollmentOutputPageSQL, "identity_mfa.otp_factors", "factor_id", "identity.mfa.enable"},
		{"regeneration", userAnonymizeRecoveryRegenerationOutputPageSQL, "identity_mfa.recovery_sets", "set_id", "identity.mfa.recovery-regenerate"},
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
						if err := f.pool.Raw().QueryRow(f.ctx, `SELECT `+method.column+` FROM `+method.table+` WHERE tenant_id=$1 AND user_id=$2 ORDER BY `+method.column+` OFFSET $3 LIMIT 1`, target.tenant, target.user, target.offset).Scan(&cursor); err != nil {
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
							origins, err := readUserAnonymizeGeneratedOutputOrigins(f.ctx, tx, kernel.UserAnonymizeCascadeScope{TenantID: identity.TenantID(target.tenant), UserID: identity.UserID(target.user)}, cursor, 64, method.query, method.purpose)
							elapsed := time.Since(started)
							if err != nil || len(origins) != target.expected {
								t.Fatal("bounded retained prefix lost creation origins", len(origins), err)
							}
							var expectedCandidates int
							if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM (SELECT created_purpose FROM `+method.table+` WHERE tenant_id=$1 AND user_id=$2 AND `+method.column+`>$3 ORDER BY `+method.column+` LIMIT 65) p WHERE created_purpose=$4`, target.tenant, target.user, cursor, method.purpose).Scan(&expectedCandidates); err != nil {
								t.Fatal(err)
							}
							candidates := 0
							for _, origin := range origins {
								if origin.original != "" {
									candidates++
								}
							}
							if candidates != expectedCandidates {
								t.Fatal("creation-purpose filtering changed native prefix", candidates, expectedCandidates)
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
	var engine, columns, indexes string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||' '||COALESCE(domain_name,udt_name),',' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='identity_mfa' AND table_name IN('totp_factors','otp_factors','recovery_sets')),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename IN('totp_factors','otp_factors','recovery_sets'))`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s; columns=%s; indexes=%s; typed query bindings=text,text,text,int4; incremental origin-read cost only, at most 64 exact owner dispatches per admitted page; kernel point-query and Reference consumer evidence remain separate", engine, columns, indexes)
}

func TestUserAnonymizeGeneratedOutputHeldBeforeOriginSchema(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2})
	user, signup := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,0,$2,'identity.password.signup')`, user, signup); err != nil {
		t.Fatal(err)
	}
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	cursorID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	cursor := string(cursorID)
	for _, held := range []bool{true, false} {
		if !held {
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=10 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
				t.Fatal(err)
			}
		}
		for _, method := range []string{"totp", "otp", "regeneration"} {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			func() {
				defer tx.Rollback(context.Background())
				if method == "regeneration" {
					got, err := EraseUserAnonymizeRecoveryRegenerationOutputPage(f.ctx, tx, scope, selection, UserAnonymizeRecoveryRegenerationOutputPage{AfterSetID: cursor, Limit: 64})
					if held && (err != nil || got != (UserAnonymizeRecoveryRegenerationOutputPageResult{Held: true})) {
						t.Fatal("hold inspected missing recovery origins or disclosed progress", got, err)
					}
					if !held && (err == nil || got != (UserAnonymizeRecoveryRegenerationOutputPageResult{})) {
						t.Fatal("missing recovery origins returned partial progress", got, err)
					}
					return
				}
				var got UserAnonymizeEnrollmentOutputPageResult
				if method == "totp" {
					got, err = EraseUserAnonymizeTOTPEnrollmentOutputPage(f.ctx, tx, scope, selection, UserAnonymizeTOTPEnrollmentOutputPage{AfterFactorID: cursor, Limit: 64})
				} else {
					got, err = EraseUserAnonymizeOTPEnrollmentOutputPage(f.ctx, tx, scope, selection, UserAnonymizeOTPEnrollmentOutputPage{AfterFactorID: cursor, Limit: 64})
				}
				if held && (err != nil || got != (UserAnonymizeEnrollmentOutputPageResult{Held: true})) {
					t.Fatal("hold inspected missing factor origins or disclosed progress", got, err)
				}
				if !held && (err == nil || got != (UserAnonymizeEnrollmentOutputPageResult{})) {
					t.Fatal("missing factor origins returned partial progress", got, err)
				}
			}()
		}
	}
}

func TestUserAnonymizeGeneratedOutputEmptyPublicPages(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, otpReplacementNativeRemovalHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,0,$2,'identity.password.signup')`, user, signup); err != nil {
		t.Fatal(err)
	}
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=10 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []uint16{1, 64} {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer tx.Rollback(context.Background())
			totp, err := EraseUserAnonymizeTOTPEnrollmentOutputPage(f.ctx, tx, scope, selection, UserAnonymizeTOTPEnrollmentOutputPage{Limit: limit})
			if err != nil || totp != (UserAnonymizeEnrollmentOutputPageResult{}) {
				t.Fatal("empty TOTP page required replacement or output-disposal schema", totp, err)
			}
			otp, err := EraseUserAnonymizeOTPEnrollmentOutputPage(f.ctx, tx, scope, selection, UserAnonymizeOTPEnrollmentOutputPage{Limit: limit})
			if err != nil || otp != (UserAnonymizeEnrollmentOutputPageResult{}) {
				t.Fatal("empty OTP page required replacement or output-disposal schema", otp, err)
			}
			regeneration, err := EraseUserAnonymizeRecoveryRegenerationOutputPage(f.ctx, tx, scope, selection, UserAnonymizeRecoveryRegenerationOutputPage{Limit: limit})
			if err != nil || regeneration != (UserAnonymizeRecoveryRegenerationOutputPageResult{}) {
				t.Fatal("empty regeneration page required output-disposal schema", regeneration, err)
			}
			assertGeneratedOutputConsumerPending(t, f.ctx, tx, scope)
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
		}()
	}
}

func assertGeneratedOutputConsumerPending(t *testing.T, ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT a.state='pending' AND u.privacy_disposition='anonymization-pending'
 FROM identity.user_anonymize_cascades a JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::numeric AND m.consumer_id='identity/mfa'`, string(scope.TenantID), string(scope.CascadeID), scope.Generation).Scan(&pending); err != nil || !pending {
		t.Fatal("generated-output traversal acknowledged or terminalized the account", err)
	}
}

const generatedOutputRecoveryOriginsSeedSQL = `
CREATE TEMP TABLE generated_recovery_origin_seed AS
 SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(seed),'hex'),'base64'),'='),'+/','-_') factor_id,
 CASE WHEN get_byte(decode(md5(seed),'hex'),0)%3=0 THEN decode(md5(seed||':regenerate'),'hex') ELSE decode(md5(seed),'hex') END command_id,
 CASE WHEN get_byte(decode(md5(seed),'hex'),0)%3=0 THEN 'identity.mfa.recovery-regenerate' ELSE 'identity.mfa.enable' END purpose
 FROM replacement_origin_seed;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT command_id,tenant_id,purpose,decode(repeat('01',32),'hex'),1,decode('01','hex') FROM generated_recovery_origin_seed WHERE purpose='identity.mfa.recovery-regenerate';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM generated_recovery_origin_seed WHERE purpose='identity.mfa.recovery-regenerate';
INSERT INTO identity_mfa.recovery_sets(tenant_id,user_id,set_id,factor_id,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
 SELECT tenant_id,user_id,translate(rtrim(encode(command_id,'base64'),'='),'+/','-_'),factor_id,1,1,3,1,1,command_id,purpose,'2026-01-01T00:00:00Z'::timestamptz
 FROM generated_recovery_origin_seed;
ANALYZE identity_mfa.recovery_sets;`
