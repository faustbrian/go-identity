//go:build integration

package mfapostgres

import (
	"context"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// Nonmatching native creation origins are intentionally not committed output
// fixtures. They must advance the retained prefix without granting disposal.
func TestUserAnonymizeGeneratedOutputPublicNonmatchingPrefix(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, replacementOutputOriginHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES('tenant-a',$1,7,0,$2,'identity.password.signup')`, user, signup); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, generatedOutputNonmatchingOriginsSQL, pgx.QueryExecModeSimpleProtocol, user); err != nil {
		t.Fatal("seed nonmatching retained native origins", err)
	}
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=10 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	for _, method := range generatedOutputPrefixTestMethods() {
		t.Run(method.name, func(t *testing.T) {
			rows, err := f.pool.Raw().Query(f.ctx, `SELECT `+method.column+` FROM `+method.table+` WHERE tenant_id='tenant-a' AND user_id=$1 ORDER BY `+method.column, user)
			if err != nil {
				t.Fatal(err)
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || len(ids) != 3 {
				t.Fatal("nonmatching native fixture did not retain three origins", err)
			}
			for _, limit := range []uint16{1, 64} {
				cursor, visited := "", 0
				for attempt := 0; attempt < 4; attempt++ {
					tx, err := f.pool.Raw().Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					func() {
						defer tx.Rollback(context.Background())
						page, err := method.call(f.ctx, tx, scope, selection, cursor, limit)
						examined := min(int(limit), len(ids)-visited)
						want := generatedOutputPrefixTestResult{examined: uint16(examined), more: visited+examined < len(ids)}
						if examined != 0 {
							want.next = ids[visited+examined-1]
						}
						if err != nil || page != want {
							t.Fatal("public page skipped nonmatching origins, dispatched other-purpose output or exceeded retained limit", err)
						}
						assertGeneratedOutputConsumerPending(t, f.ctx, tx, scope)
						if attempt == 0 {
							if err := tx.Rollback(f.ctx); err != nil {
								t.Fatal(err)
							}
							retry, err := f.pool.Raw().Begin(f.ctx)
							if err != nil {
								t.Fatal(err)
							}
							defer retry.Rollback(context.Background())
							replayed, err := method.call(f.ctx, retry, scope, selection, cursor, limit)
							if err != nil || replayed != page {
								t.Fatal("rolled-back nonmatching prefix did not resume deterministically", err)
							}
							if err := retry.Commit(f.ctx); err != nil {
								t.Fatal(err)
							}
						} else if err := tx.Commit(f.ctx); err != nil {
							t.Fatal(err)
						}
						visited += examined
						cursor = page.next
					}()
					if visited == len(ids) {
						break
					}
				}
				if visited != len(ids) {
					t.Fatal("bounded public traversal failed to exhaust retained nonmatching prefix")
				}
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				func() {
					defer tx.Rollback(context.Background())
					page, err := method.call(f.ctx, tx, scope, selection, cursor, limit)
					if err != nil || page != (generatedOutputPrefixTestResult{}) {
						t.Fatal("exhausted public prefix retained a cursor or disclosed other-method origins", err)
					}
				}()
			}
			for _, variant := range []struct {
				name string
				edit func(*kernel.UserAnonymizeCascadeScope, *kernel.UserAnonymizeConsumerSelection)
			}{
				{"foreign subject", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) {
					s.UserID = "other-subject"
				}},
				{"foreign cascade generation", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) { s.Generation++ }},
				{"wrong consumer", func(_ *kernel.UserAnonymizeCascadeScope, s *kernel.UserAnonymizeConsumerSelection) {
					s.ID = "identity/password"
				}},
				{"changed frozen contract", func(_ *kernel.UserAnonymizeCascadeScope, s *kernel.UserAnonymizeConsumerSelection) {
					s.Contract.Version++
				}},
				{"changed frozen retention", func(_ *kernel.UserAnonymizeCascadeScope, s *kernel.UserAnonymizeConsumerSelection) {
					s.RetentionPolicyVersion++
				}},
			} {
				t.Run(variant.name, func(t *testing.T) {
					tx, err := f.pool.Raw().Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer tx.Rollback(context.Background())
					selected, pinned := scope, selection
					variant.edit(&selected, &pinned)
					got, err := method.call(f.ctx, tx, selected, pinned, "", 1)
					if err == nil || got != (generatedOutputPrefixTestResult{}) {
						t.Fatal("public origin page admitted unrelated scope or frozen consumer contract")
					}
				})
			}
		})
	}
}

type generatedOutputPrefixTestResult struct {
	held, more       bool
	examined, staged uint16
	next             string
}

type generatedOutputPrefixTestMethod struct {
	name, table, column string
	call                func(context.Context, pgx.Tx, kernel.UserAnonymizeCascadeScope, kernel.UserAnonymizeConsumerSelection, string, uint16) (generatedOutputPrefixTestResult, error)
}

func generatedOutputPrefixTestMethods() []generatedOutputPrefixTestMethod {
	return []generatedOutputPrefixTestMethod{
		{"totp", "identity_mfa.totp_factors", "factor_id", func(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, after string, limit uint16) (generatedOutputPrefixTestResult, error) {
			p, err := EraseUserAnonymizeTOTPEnrollmentOutputPage(ctx, tx, scope, selection, UserAnonymizeTOTPEnrollmentOutputPage{AfterFactorID: after, Limit: limit})
			return generatedOutputPrefixTestResult{p.Held, p.More, p.Examined, p.Staged, p.NextFactorID}, err
		}},
		{"otp", "identity_mfa.otp_factors", "factor_id", func(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, after string, limit uint16) (generatedOutputPrefixTestResult, error) {
			p, err := EraseUserAnonymizeOTPEnrollmentOutputPage(ctx, tx, scope, selection, UserAnonymizeOTPEnrollmentOutputPage{AfterFactorID: after, Limit: limit})
			return generatedOutputPrefixTestResult{p.Held, p.More, p.Examined, p.Staged, p.NextFactorID}, err
		}},
		{"regeneration", "identity_mfa.recovery_sets", "set_id", func(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, after string, limit uint16) (generatedOutputPrefixTestResult, error) {
			p, err := EraseUserAnonymizeRecoveryRegenerationOutputPage(ctx, tx, scope, selection, UserAnonymizeRecoveryRegenerationOutputPage{AfterSetID: after, Limit: limit})
			return generatedOutputPrefixTestResult{p.Held, p.More, p.Examined, p.Staged, p.NextSetID}, err
		}},
	}
}

const generatedOutputNonmatchingOriginsSQL = `
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(method||':generated-prefix:'||n),'hex'),'tenant-a','identity.mfa.factor-update',decode(repeat('01',32),'hex'),1,decode('01','hex')
 FROM generate_series(1,3) n CROSS JOIN (VALUES('totp'),('otp')) m(method);
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(method||':generated-prefix:'||n),'hex'),'tenant-a','identity.mfa.factor-update'
 FROM generate_series(1,3) n CROSS JOIN (VALUES('totp'),('otp')) m(method);
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT 'tenant-a',$1,translate(rtrim(encode(decode(md5('totp:generated-prefix:'||n),'hex'),'base64'),'='),'+/','-_'),3,1,1,'SHA1',6,30,1,'synthetic issuer',
 decode(md5('totp:generated-prefix:'||n),'hex'),'identity.mfa.factor-update','2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz FROM generate_series(1,3) n;
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT 'tenant-a',$1,translate(rtrim(encode(decode(md5('otp:generated-prefix:'||n),'hex'),'base64'),'='),'+/','-_'),3,1,1,'email',
 decode(md5('otp:generated-prefix:'||n),'hex'),'identity.mfa.factor-update','2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz FROM generate_series(1,3) n;
INSERT INTO identity_mfa.recovery_sets(tenant_id,user_id,set_id,factor_id,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
 SELECT tenant_id,user_id,factor_id,factor_id,1,1,3,1,1,created_command_id,created_purpose,created_at
 FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$1;`
