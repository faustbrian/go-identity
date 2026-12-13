//go:build integration

package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// Storage witnesses deliberately do not invent committed URI command plans.
// The Reference composition proves real dispatch and output disposal separately.
func TestUserAnonymizeTOTPURIOutputPageNativeRevealLineage(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, URIRevealMigrationSource{Base: otpReplacementNativeRemovalHistory(), Version: 11})
	if _, err := f.pool.Raw().Exec(f.ctx, replacementOutputOriginsSeedSQL+totpURIOutputPageRevealSeedSQL); err != nil {
		t.Fatal("seed retained native reveal attribution", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `WITH first_factors AS (SELECT factor_id,row_number() OVER(ORDER BY factor_id) n FROM identity_mfa.totp_factors WHERE tenant_id='tenant-hot' AND user_id='origin-1' ORDER BY factor_id LIMIT 3)
 UPDATE identity_mfa.totp_factors f SET state=s.n,encrypted_secret=CASE WHEN s.n<3 THEN decode('01','hex') END,confirmed_at=CASE WHEN s.n=2 THEN created_at+interval '1 minute' END
 FROM first_factors s WHERE f.tenant_id='tenant-hot' AND f.user_id='origin-1' AND f.factor_id=s.factor_id`); err != nil {
		t.Fatal("retain pending, active and revoked native origins", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-hot", UserID: "origin-1"}
	origins, err := readUserAnonymizeTOTPURIOutputOrigins(f.ctx, tx, scope, "", 64)
	if err != nil || len(origins) != 65 {
		t.Fatal("URI traversal did not retain the bounded original factor prefix", len(origins), err)
	}
	matched := 0
	for _, origin := range origins {
		var created, revealed []byte
		var consumed bool
		if err := tx.QueryRow(f.ctx, `SELECT created_command_id,reveal_command_id,reveal_consumed FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`, string(scope.TenantID), string(scope.UserID), origin.factor).Scan(&created, &revealed, &consumed); err != nil {
			t.Fatal(err)
		}
		if !consumed {
			if origin.original != "" {
				t.Fatal("unrevealed factor was treated as URI output")
			}
			continue
		}
		matched++
		want := identity.CommandID(base64.RawURLEncoding.EncodeToString(revealed))
		if origin.original != want || origin.original == identity.CommandID(base64.RawURLEncoding.EncodeToString(created)) {
			t.Fatal("URI discovery substituted enrollment command lineage")
		}
	}
	if matched == 0 || matched == len(origins) {
		t.Fatal("synthetic fixture did not mix revealed and unrevealed retained factors")
	}
}

func TestUserAnonymizeTOTPURIOutputPageRejectsUnprovenReveal(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, URIRevealMigrationSource{Base: otpReplacementNativeRemovalHistory(), Version: 11})
	user, signup := f.prepare(t, "identity.password.signup")
	seedTOTPURIOutputPageSubject(t, f, user, signup)
	// This attributed native row has no committed URI plan/receipt or output.
	// The public kernel, not native row presence, must decide disposal authority.
	command := insertUserAnonymizeTOTPVerificationJournal(t, f, "identity.mfa.totp-uri")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.totp_factors SET reveal_consumed=true,reveal_command_id=$2,reveal_before_version=1,row_version=2
 WHERE tenant_id='tenant-a' AND user_id=$1 AND factor_id=(SELECT min(factor_id) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$1)`, user, command); err != nil {
		t.Fatal(err)
	}
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	releaseTOTPURIOutputPageHold(t, f, user)
	accounts := kernel.AccountMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	prepared := kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: accounts, Version: 13}, Version: 14}
	counters, err := (kernel.CounterPreparationMigrationSource{Base: prepared, Version: 21}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.apply(t, counters[len(counters)-1])
	disposal, err := (kernel.UserAnonymizeTOTPURIOutputMigrationSource{Version: 22, ValidationVersion: 23}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range disposal {
		f.apply(t, migration)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	got, err := EraseUserAnonymizeTOTPURIOutputPage(f.ctx, tx, scope, selection, UserAnonymizeTOTPURIOutputPage{Limit: 64})
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || got != (UserAnonymizeTOTPURIOutputPageResult{}) {
		t.Fatal("native attribution bypassed exact committed URI owner validation", got, err)
	}
	assertGeneratedOutputConsumerPending(t, f.ctx, tx, scope)
}

func TestUserAnonymizeTOTPURIOutputPageLegacyConsumedFailsClosed(t *testing.T) {
	// This real history predates URI attribution. Applying URIReveal must not
	// turn already-consumed factors into unrevealed or disposed outputs.
	f := newSSOOIDCJITFactorMigrationFixture(t, otpReplacementNativeRemovalHistory())
	user, signup := f.prepare(t, "identity.password.signup")
	seedTOTPURIOutputPageSubject(t, f, user, signup)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.totp_factors SET reveal_consumed=true WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	history, err := (URIRevealMigrationSource{Base: otpReplacementNativeRemovalHistory(), Version: 11}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.apply(t, history[len(history)-1])
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	releaseTOTPURIOutputPageHold(t, f, user)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	got, err := EraseUserAnonymizeTOTPURIOutputPage(f.ctx, tx, scope, selection, UserAnonymizeTOTPURIOutputPage{Limit: 64})
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || got != (UserAnonymizeTOTPURIOutputPageResult{}) {
		t.Fatal("unattributed historical reveal was silently treated as absent or disposed", got, err)
	}
	assertGeneratedOutputConsumerPending(t, f.ctx, tx, scope)
	var untouched bool
	if err := tx.QueryRow(f.ctx, `SELECT bool_and(reveal_consumed AND reveal_command_id IS NULL AND reveal_before_version IS NULL) FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$1`, user).Scan(&untouched); err != nil || !untouched {
		t.Fatal("legacy fail-closed traversal rewrote retained reveal history", err)
	}
}

func TestUserAnonymizeTOTPURIOutputPageHeldBeforeOptionalSchema(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2})
	user, signup := f.prepare(t, "identity.password.signup")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES('tenant-a',$1,7,0,$2,'identity.password.signup')`, user, signup); err != nil {
		t.Fatal(err)
	}
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	for _, held := range []bool{true, false} {
		if !held {
			releaseTOTPURIOutputPageHold(t, f, user)
		}
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer tx.Rollback(context.Background())
			got, err := EraseUserAnonymizeTOTPURIOutputPage(f.ctx, tx, scope, selection, UserAnonymizeTOTPURIOutputPage{Limit: 1})
			if held && (err != nil || got != (UserAnonymizeTOTPURIOutputPageResult{Held: true})) {
				t.Fatal("hold inspected optional native URI schema or disclosed progress", got, err)
			}
			if !held && (err == nil || got != (UserAnonymizeTOTPURIOutputPageResult{})) {
				t.Fatal("missing optional URI schema returned successful progress", got, err)
			}
		}()
	}
}

func TestUserAnonymizeTOTPURIOutputPagePublicUnrevealedPrefix(t *testing.T) {
	f := newSSOOIDCJITFactorMigrationFixture(t, URIRevealMigrationSource{Base: otpReplacementNativeRemovalHistory(), Version: 11})
	user, signup := f.prepare(t, "identity.password.signup")
	seedTOTPURIOutputPageSubject(t, f, user, signup)
	scope, selection, _, _ := prepareContinuationScopeErasureAdmission(t, f, user)
	releaseTOTPURIOutputPageHold(t, f, user)
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id=$1 ORDER BY factor_id`, user)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(ids) != 3 {
		t.Fatal("unrevealed synthetic fixture did not retain three factors", err)
	}
	for _, limit := range []uint16{1, 64} {
		cursor, visited := "", 0
		for visited < len(ids) {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			func() {
				defer tx.Rollback(context.Background())
				got, err := EraseUserAnonymizeTOTPURIOutputPage(f.ctx, tx, scope, selection, UserAnonymizeTOTPURIOutputPage{AfterFactorID: cursor, Limit: limit})
				examined := min(int(limit), len(ids)-visited)
				want := UserAnonymizeTOTPURIOutputPageResult{More: visited+examined < len(ids), Examined: uint16(examined), NextFactorID: ids[visited+examined-1]}
				if err != nil || got != want {
					t.Fatal("unrevealed prefix skipped native origins or dispatched creation commands", got, err)
				}
				assertGeneratedOutputConsumerPending(t, f.ctx, tx, scope)
				// Rollback is caller-owned; the same trusted cursor must replay.
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				retry, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer retry.Rollback(context.Background())
				replayed, err := EraseUserAnonymizeTOTPURIOutputPage(f.ctx, retry, scope, selection, UserAnonymizeTOTPURIOutputPage{AfterFactorID: cursor, Limit: limit})
				if err != nil || replayed != got {
					t.Fatal("caller rollback changed unrevealed prefix replay", replayed, err)
				}
				if err := retry.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
				visited += examined
				cursor = got.NextFactorID
			}()
		}
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		got, callErr := EraseUserAnonymizeTOTPURIOutputPage(f.ctx, tx, scope, selection, UserAnonymizeTOTPURIOutputPage{AfterFactorID: cursor, Limit: limit})
		_ = tx.Rollback(context.Background())
		if callErr != nil || got != (UserAnonymizeTOTPURIOutputPageResult{}) {
			t.Fatal("exhausted URI prefix disclosed a cursor or unrelated rows", got, callErr)
		}
	}
	for _, edit := range []func(*kernel.UserAnonymizeCascadeScope, *kernel.UserAnonymizeConsumerSelection){
		func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) {
			s.UserID = "other-subject"
		},
		func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) {
			s.TenantID = "other-tenant"
		},
		func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeConsumerSelection) { s.Generation++ },
		func(_ *kernel.UserAnonymizeCascadeScope, s *kernel.UserAnonymizeConsumerSelection) {
			s.Contract.Version++
		},
		func(_ *kernel.UserAnonymizeCascadeScope, s *kernel.UserAnonymizeConsumerSelection) {
			s.RetentionPolicyVersion++
		},
	} {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		selected, pinned := scope, selection
		edit(&selected, &pinned)
		got, callErr := EraseUserAnonymizeTOTPURIOutputPage(f.ctx, tx, selected, pinned, UserAnonymizeTOTPURIOutputPage{Limit: 1})
		_ = tx.Rollback(context.Background())
		if callErr == nil || got != (UserAnonymizeTOTPURIOutputPageResult{}) {
			t.Fatal("URI prefix admitted foreign scope or changed frozen consumer", got, callErr)
		}
	}
}

func seedTOTPURIOutputPageSubject(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, user string, signup []byte) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES('tenant-a',$1,7,0,$2,'identity.password.signup')`, user, signup); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, totpURIOutputPageUnrevealedSeedSQL, pgx.QueryExecModeSimpleProtocol, user); err != nil {
		t.Fatal("seed retained native unrevealed factors", err)
	}
}

func releaseTOTPURIOutputPageHold(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, user string) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=10 WHERE tenant_id='tenant-a' AND user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
}

const totpURIOutputPageUnrevealedSeedSQL = `
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5('totp:uri-prefix:'||n),'hex'),'tenant-a','identity.mfa.factor-update',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM generate_series(1,3) n;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5('totp:uri-prefix:'||n),'hex'),'tenant-a','identity.mfa.factor-update' FROM generate_series(1,3) n;
INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT 'tenant-a',$1,translate(rtrim(encode(decode(md5('totp:uri-prefix:'||n),'hex'),'base64'),'='),'+/','-_'),3,1,1,'SHA1',6,30,1,'synthetic issuer',
 decode(md5('totp:uri-prefix:'||n),'hex'),'identity.mfa.factor-update','2026-01-01T00:00:00Z'::timestamptz,'2026-01-01T00:05:00Z'::timestamptz FROM generate_series(1,3) n;`

const totpURIOutputPageRevealSeedSQL = `
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(md5(seed||':uri'),'hex'),tenant_id,'identity.mfa.totp-uri',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM replacement_origin_seed WHERE get_byte(decode(md5(seed),'hex'),0)%3=0;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT decode(md5(seed||':uri'),'hex'),tenant_id,'identity.mfa.totp-uri' FROM replacement_origin_seed WHERE get_byte(decode(md5(seed),'hex'),0)%3=0;
UPDATE identity_mfa.totp_factors f SET reveal_consumed=true,reveal_command_id=decode(md5(s.seed||':uri'),'hex'),reveal_before_version=1,row_version=2
 FROM replacement_origin_seed s WHERE (f.tenant_id,f.user_id,f.created_command_id)=(s.tenant_id,s.user_id,decode(md5(s.seed),'hex')) AND get_byte(decode(md5(s.seed),'hex'),0)%3=0;
ANALYZE identity_mfa.totp_factors;`
