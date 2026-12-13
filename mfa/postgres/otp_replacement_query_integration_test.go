//go:build integration

package mfapostgres

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// Storage-only fixture: these native rows establish schema and query behavior,
// not authentication. The composed Reference journey supplies genuine enrolled
// OTP, active action proof, delivered successor code and required session effects.
func TestOTPReplacementRecipientPointQueryPostgres(t *testing.T) {
	removal := otpReplacementNativeRemovalHistory()
	f := newSSOOIDCJITFactorMigrationFixture(t, removal)
	var predecessor, definition string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT conname,pg_get_constraintdef(oid) FROM pg_constraint
 WHERE conrelid='identity_mfa.otp_factor_update_effects'::regclass AND contype='c'
 AND pg_get_constraintdef(oid) LIKE '%after_authority%'
 AND pg_get_constraintdef(oid) LIKE '%before_authority%'`).Scan(&predecessor, &definition); err != nil {
		t.Fatal("observe the installed OTP authority version constraint", err)
	}
	if predecessor != "otp_factor_update_effects_check1" {
		t.Fatal("unmodified management history installed an unexpected authority check", predecessor, definition)
	}
	steps, err := otpReplacementMigrationFixtureSource(removal, 21).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps[len(steps)-5:] {
		applyOTPReplacementMigration(t, f, step)
	}
	var replaced bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_constraint
  WHERE conrelid='identity_mfa.otp_factor_update_effects'::regclass
   AND conname='otp_factor_update_effects_after_authority_check')
 AND NOT EXISTS(SELECT 1 FROM pg_constraint
  WHERE conrelid='identity_mfa.otp_factor_update_effects'::regclass
   AND conname='otp_factor_update_effects_check1')`).Scan(&replaced); err != nil || !replaced {
		t.Fatal("forward replacement did not replace the exact old authority constraint", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err = tx.Exec(f.ctx, `SET LOCAL statement_timeout='5s';SET LOCAL lock_timeout='250ms';
INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'tenant-a','replacement-plan-'||n,'active',1 FROM generate_series(1,3000) n;
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
SELECT tenant_id,user_id,user_id||'-email','email',user_id||'@example.invalid',true,true,1,2,1,clock_timestamp()-interval '2 minutes' FROM identity.users WHERE user_id LIKE 'replacement-plan-%';
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT decode(md5(user_id||purpose),'hex'),tenant_id,purpose,decode(repeat('01',32),'hex'),1,decode('01','hex') FROM identity.users CROSS JOIN (VALUES('identity.password.signup'),('identity.mfa.enable'),('identity.mfa.otp-verify')) p(purpose) WHERE user_id LIKE 'replacement-plan-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
SELECT decode(md5(user_id||purpose),'hex'),tenant_id,purpose
FROM identity.users CROSS JOIN (VALUES('identity.password.signup'),('identity.mfa.enable'),('identity.mfa.otp-verify')) p(purpose)
WHERE tenant_id='tenant-a' AND user_id LIKE 'replacement-plan-%';
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
SELECT tenant_id,user_id,1,1,decode(md5(user_id||'identity.password.signup'),'hex'),'identity.password.signup' FROM identity.users WHERE user_id LIKE 'replacement-plan-%';
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before)
SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(user_id),'hex'),'base64'),'='),'+/','-_'),2,1,2,'email',user_id||'-email',1,1,
decode(md5(user_id||'identity.mfa.enable'),'hex'),'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes',clock_timestamp()-interval '30 seconds',decode(md5(user_id||'identity.mfa.otp-verify'),'hex'),1,1 FROM identity.users WHERE user_id LIKE 'replacement-plan-%';
ANALYZE identity_mfa.otp_factors;`); err != nil {
		t.Fatal("populate native replacement query distribution", err)
	}
	var factor, engine, indexes string
	if err = tx.QueryRow(f.ctx, `SELECT factor_id,version(),(SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity_mfa' AND tablename='otp_factors') FROM identity_mfa.otp_factors WHERE tenant_id='tenant-a' AND user_id='replacement-plan-1'`).Scan(&factor, &engine, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s; native active email OTP factors=3000 in one tenant; indexes=%s; SQL=%s; bindings=string,string,string,string; no forced planner settings", engine, indexes, otpReplacementRecipientSQL)
	for _, target := range []struct {
		name, tenant, user, version string
		present                     bool
	}{
		{"exact", "tenant-a", "replacement-plan-1", "2", true},
		{"stale-version", "tenant-a", "replacement-plan-1", "1", false},
		{"wrong-user", "tenant-a", "replacement-plan-2", "2", false},
		{"wrong-tenant", "absent-tenant", "replacement-plan-1", "2", false},
	} {
		t.Run(target.name, func(t *testing.T) {
			args := []any{target.tenant, target.user, factor, target.version}
			started := time.Now()
			var identifier string
			err := tx.QueryRow(f.ctx, otpReplacementRecipientSQL, args...).Scan(&identifier)
			elapsed := time.Since(started)
			if target.present {
				if err != nil || identifier != "replacement-plan-1-email" {
					t.Fatal("recipient point result changed", err)
				}
			} else if !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("foreign/stale factor selected recipient", err)
			}
			var wire []byte
			if err = tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+otpReplacementRecipientSQL, args...).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			var plan []struct{ Plan otpReplacementPlanNode }
			if json.Unmarshal(wire, &plan) != nil || len(plan) != 1 {
				t.Fatal("invalid query plan")
			}
			inspectOTPReplacementPointPlan(t, plan[0].Plan)
			t.Logf("client=%s; plan=%s; incremental recipient read only, not whole workflow or production latency", elapsed, wire)
		})
	}
}

func otpReplacementNativeRemovalHistory() OTPFactorRemovalMigrationSource {
	base := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	refs := FactorReferenceMigrationSource{Base: base, Version: 5}
	factors := OTPFactorMigrationSource{Base: refs, Version: 6}
	proofs := OTPFactorVerificationMigrationSource{Base: FactorVerificationMigrationSource{Base: factors, Version: 7}, Version: 8}
	return OTPFactorRemovalMigrationSource{Base: OTPFactorManagementMigrationSource{Base: proofs, Version: 9}, Version: 10}
}

func applyOTPReplacementMigration(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, step migrations.Migration) {
	t.Helper()
	if step.TransactionMode() == migrations.TransactionModeNone {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("apply actual concurrent replacement index outside a transaction", step.Version(), err)
		}
		return
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err := tx.Exec(f.ctx, step.UpSQL()); err != nil {
		t.Fatal("apply actual transactional replacement schema stage", step.Version(), err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestOTPReplacementStagedMigrationPostgres(t *testing.T) {
	for _, profile := range []struct {
		name              string
		retained, disable bool
	}{
		{"clean-removal-prefix", false, false},
		{"retained-rename-removal", true, false},
		{"retained-disable-prefix", true, true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			var base migrations.Source = otpReplacementNativeRemovalHistory()
			if profile.disable {
				base = OTPDisableMigrationSource{Base: base, Version: 20}
			}
			f := newSSOOIDCJITFactorMigrationFixture(t, base)
			if profile.retained {
				insertOTPReplacementRetainedRows(t, f, profile.disable)
			}
			before := otpReplacementRetainedRows(t, f)
			beforeHeaps := otpReplacementHeapFiles(t, f)
			history, err := otpReplacementMigrationFixtureSource(base, 21).Load(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			steps := history[len(history)-5:]
			for i, step := range steps {
				applyOTPReplacementMigration(t, f, step)
				if after := otpReplacementRetainedRows(t, f); after != before {
					t.Fatal("schema rollout rewrote retained factor, recovery or rename/removal/disable receipts")
				}
				if afterHeaps := otpReplacementHeapFiles(t, f); afterHeaps != beforeHeaps {
					t.Fatal("replacement schema expansion rewrote an existing table heap")
				}
				var count int
				var validated int
				expectedValidated := 0
				if i > 0 {
					expectedValidated = 9
				}
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE convalidated)
FROM pg_constraint WHERE connamespace='identity_mfa'::regnamespace AND conname=ANY($1::text[])`, []string{
					"otp_factors_created_purpose_check", "otp_replacement_binding", "otp_replacement_predecessor",
					"recovery_sets_created_purpose_check", "otp_factor_update_effects_action_check",
					"otp_factor_update_recovery_identity_check", "otp_factor_update_effects_after_authority_check",
					"otp_factor_update_replacement_target", "otp_factor_update_replacement_factor",
				}).Scan(&count, &validated); err != nil || count != 9 || validated != expectedValidated {
					t.Fatal("replacement constraints were not separately added NOT VALID then validated", count, validated, err)
				}
				var indexes, usable int
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE indisvalid AND indisready)
FROM pg_index JOIN pg_class ON pg_class.oid=indexrelid
WHERE relnamespace='identity_mfa'::regnamespace AND relname=ANY($1::text[])`, []string{
					"otp_one_pending_replacement", "otp_replacement_pending_user_expiry", "otp_replacement_totp_pending_user_expiry",
				}).Scan(&indexes, &usable); err != nil {
					t.Fatal(err)
				}
				expected := 0
				if i >= 2 {
					expected = i - 1
				}
				if indexes != expected || usable != expected {
					t.Fatal("replacement indexes were not independently built and usable", indexes, usable, expected)
				}
			}
			// A same-name index must fail instead of being adopted on a retry.
			_, err = f.pool.Raw().Exec(f.ctx, steps[2].UpSQL())
			requireSSOOIDCJITFactorPostgresError(t, err, "42P07", "")
		})
	}
}

func otpReplacementHeapFiles(t *testing.T, f *ssoOIDCJITFactorMigrationFixture) string {
	t.Helper()
	var heaps string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_array(
pg_relation_filenode('identity_mfa.otp_factors'),pg_relation_filenode('identity_mfa.recovery_sets'),pg_relation_filenode('identity_mfa.otp_factor_update_effects'))::text`).Scan(&heaps); err != nil {
		t.Fatal("observe existing replacement table heaps", err)
	}
	return heaps
}

func TestOTPReplacementConcurrentIndexRejectsInvalidRetryPostgres(t *testing.T) {
	base := OTPDisableMigrationSource{Base: otpReplacementNativeRemovalHistory(), Version: 20}
	f := newSSOOIDCJITFactorMigrationFixture(t, base)
	insertOTPReplacementRetainedRows(t, f, true)
	history, err := otpReplacementMigrationFixtureSource(base, 21).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	steps := history[len(history)-5:]
	for _, step := range steps[:2] {
		applyOTPReplacementMigration(t, f, step)
	}
	// These are storage-only pre-cutover rows, not native admitted replacements.
	// A genuine failed concurrent build must leave a visible recovery obligation.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT decode(md5('replacement-duplicate-'||n),'hex'),'tenant-a','identity.mfa.factor-update',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM generate_series(1,2) n;
INSERT INTO identity.commands(command_id,tenant_id,purpose)
SELECT decode(md5('replacement-duplicate-'||n),'hex'),'tenant-a','identity.mfa.factor-update' FROM generate_series(1,2) n;
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at,replaces_factor_id,replaces_version)
SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5('replacement-duplicate-'||n),'hex'),'base64'),'='),'+/','-_'),1,1,1,channel,identifier_id,identifier_version,verification_version,
decode(md5('replacement-duplicate-'||n),'hex'),'identity.mfa.factor-update',clock_timestamp(),clock_timestamp()+interval '5 minutes',factor_id,row_version
FROM identity_mfa.otp_factors CROSS JOIN generate_series(1,2) n WHERE tenant_id='tenant-a' AND user_id='replacement-rollout-rename';`); err != nil {
		t.Fatal("populate duplicate pending successors before the separate uniqueness stage", err)
	}
	for _, version := range []string{"0", "-1", "1.5", "1.0", "18446744073709551616"} {
		_, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.otp_factors SET replaces_version=$1::numeric WHERE tenant_id='tenant-a' AND user_id='replacement-rollout-rename' AND replaces_factor_id IS NOT NULL`, version)
		requireSSOOIDCJITFactorPostgresError(t, err, "23514", "otp_replacement_binding")
	}
	for _, version := range []string{"1", "18446744073709551615"} {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.otp_factors SET replaces_version=$1::numeric WHERE tenant_id='tenant-a' AND user_id='replacement-rollout-rename' AND replaces_factor_id IS NOT NULL`, version); err != nil {
			t.Fatal("metadata-only version CHECK rejected the identity.version bounds", err)
		}
	}
	_, err = f.pool.Raw().Exec(f.ctx, steps[2].UpSQL())
	requireSSOOIDCJITFactorPostgresError(t, err, "23505", "otp_one_pending_replacement")
	var invalid bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT NOT indisvalid FROM pg_index WHERE indexrelid='identity_mfa.otp_one_pending_replacement'::regclass`).Scan(&invalid); err != nil || !invalid {
		t.Fatal("failed concurrent build did not expose its invalid index", err)
	}
	_, err = f.pool.Raw().Exec(f.ctx, steps[2].UpSQL())
	requireSSOOIDCJITFactorPostgresError(t, err, "42P07", "")
}

func otpReplacementRetainedRows(t *testing.T, f *ssoOIDCJITFactorMigrationFixture) string {
	t.Helper()
	var rows string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_array(
 (SELECT coalesce(jsonb_agg(to_jsonb(f)-'replaces_factor_id'-'replaces_version' ORDER BY factor_id),'[]') FROM identity_mfa.otp_factors f),
 (SELECT coalesce(jsonb_agg(to_jsonb(e)-'replacement_factor_id' ORDER BY command_id),'[]') FROM identity_mfa.otp_factor_update_effects e),
 (SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY set_id),'[]') FROM identity_mfa.recovery_sets r))::text`).Scan(&rows); err != nil {
		t.Fatal("snapshot retained native rows", err)
	}
	return rows
}

func insertOTPReplacementRetainedRows(t *testing.T, f *ssoOIDCJITFactorMigrationFixture, disable bool) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
SELECT 'tenant-a','replacement-rollout-'||name,'active',1 FROM (VALUES('rename'),('remove'),('disable')) p(name);
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
SELECT tenant_id,user_id,user_id||'-email','email',user_id||'@example.invalid',true,true,1,2,1,clock_timestamp()-interval '2 minutes'
FROM identity.users WHERE tenant_id='tenant-a' AND user_id LIKE 'replacement-rollout-%';
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT decode(md5(user_id||purpose),'hex'),tenant_id,purpose,decode(repeat('01',32),'hex'),1,decode('01','hex')
FROM identity.users CROSS JOIN (VALUES('identity.password.signup'),('identity.mfa.enable'),('identity.mfa.otp-verify'),('identity.mfa.factor-update'),('identity.mfa.disable')) p(purpose)
WHERE tenant_id='tenant-a' AND user_id LIKE 'replacement-rollout-%';
INSERT INTO identity.commands(command_id,tenant_id,purpose)
SELECT decode(md5(user_id||purpose),'hex'),tenant_id,purpose
FROM identity.users CROSS JOIN (VALUES('identity.password.signup'),('identity.mfa.enable'),('identity.mfa.otp-verify'),('identity.mfa.factor-update'),('identity.mfa.disable')) p(purpose)
WHERE tenant_id='tenant-a' AND user_id LIKE 'replacement-rollout-%';
INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
SELECT tenant_id,user_id,2,1,decode(md5(user_id||'identity.password.signup'),'hex'),'identity.password.signup'
FROM identity.users WHERE tenant_id='tenant-a' AND user_id LIKE 'replacement-rollout-%';
INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before)
SELECT tenant_id,user_id,translate(rtrim(encode(decode(md5(user_id),'hex'),'base64'),'='),'+/','-_'),2,1,2,'email',user_id||'-email',1,1,
decode(md5(user_id||'identity.mfa.enable'),'hex'),'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 minutes',clock_timestamp()-interval '30 seconds',decode(md5(user_id||'identity.mfa.otp-verify'),'hex'),1,1
FROM identity.users WHERE tenant_id='tenant-a' AND user_id LIKE 'replacement-rollout-%';
INSERT INTO identity_mfa.recovery_sets(tenant_id,user_id,set_id,factor_id,factor_method,set_version,row_version,state,code_count,key_version,created_command_id,created_purpose,created_at)
SELECT tenant_id,user_id,factor_id,factor_id,'otp',1,1,2,1,1,created_command_id,created_purpose,created_at FROM identity_mfa.otp_factors WHERE tenant_id='tenant-a' AND user_id LIKE 'replacement-rollout-%';
INSERT INTO identity_mfa.otp_factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
SELECT translate(rtrim(encode(activation_command_id,'base64'),'='),'+/','-_'),tenant_id,user_id,factor_id,1,1,activation_command_id,'identity.mfa.otp-verify',decode('01','hex')
FROM identity_mfa.otp_factors WHERE tenant_id='tenant-a' AND user_id LIKE 'replacement-rollout-%';
INSERT INTO identity_mfa.otp_factor_update_effects(tenant_id,user_id,command_id,purpose,factor_id,before_version,after_version,before_authority,after_authority,proof_id,action,recovery_identity)
SELECT f.tenant_id,f.user_id,decode(md5(f.user_id||'identity.mfa.factor-update'),'hex'),'identity.mfa.factor-update',f.factor_id,1,2,1,2,p.proof_id,
CASE WHEN f.user_id='replacement-rollout-rename' THEN 1 ELSE 2 END,
CASE WHEN f.user_id='replacement-rollout-rename' THEN NULL ELSE decode(repeat('01',32),'hex') END
FROM identity_mfa.otp_factors f JOIN identity_mfa.otp_factor_verifications p USING(tenant_id,user_id,factor_id)
WHERE f.tenant_id='tenant-a' AND f.user_id IN('replacement-rollout-rename','replacement-rollout-remove');`); err != nil {
		t.Fatal("populate previously supported native factor, recovery, rename and removal rows", err)
	}
	if disable {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.otp_factor_update_effects(tenant_id,user_id,command_id,purpose,factor_id,before_version,after_version,before_authority,after_authority,proof_id,action,recovery_identity,disable_target)
SELECT f.tenant_id,f.user_id,decode(md5(f.user_id||'identity.mfa.disable'),'hex'),'identity.mfa.disable',f.factor_id,1,2,1,2,p.proof_id,2,decode(repeat('01',32),'hex'),1
FROM identity_mfa.otp_factors f JOIN identity_mfa.otp_factor_verifications p USING(tenant_id,user_id,factor_id)
WHERE f.tenant_id='tenant-a' AND f.user_id='replacement-rollout-disable'`); err != nil {
			t.Fatal("populate previously supported disable receipt", err)
		}
	}
}

type otpReplacementPlanNode struct {
	Type     string  `json:"Node Type"`
	Relation string  `json:"Relation Name"`
	Rows     float64 `json:"Actual Rows"`
	Loops    float64 `json:"Actual Loops"`
	Filtered float64 `json:"Rows Removed by Filter"`
	Plans    []otpReplacementPlanNode
}

func inspectOTPReplacementPointPlan(t *testing.T, node otpReplacementPlanNode) {
	t.Helper()
	if node.Relation == "otp_factors" && (node.Type == "Seq Scan" || (node.Rows+node.Filtered)*node.Loops > 1) {
		t.Errorf("replacement recipient examined neighboring factors: %+v", node)
	}
	for _, child := range node.Plans {
		inspectOTPReplacementPointPlan(t, child)
	}
}
