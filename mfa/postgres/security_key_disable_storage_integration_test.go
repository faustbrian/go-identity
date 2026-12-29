//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// applySecurityKeyDisableStep applies one disable storage step as the
// migration source returns it, in its own transaction.
func applySecurityKeyDisableStep(t *testing.T, ctx context.Context, pool *database.Pool, sql string) error {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, sql); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

// installSecurityKeyDisableStorage applies the expand, validate and cutover
// steps.
func installSecurityKeyDisableStorage(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	for _, sql := range []string{securityKeyDisableExpandSQL, securityKeyDisableValidateSQL, securityKeyDisableCutoverSQL} {
		if err := applySecurityKeyDisableStep(t, ctx, pool, sql); err != nil {
			t.Fatal("security-key disable storage", err)
		}
	}
}

// seedSecurityKeyDisableCommand stores a committed-shape identity.mfa.disable
// command for proof-use and effect probes.
func seedSecurityKeyDisableCommand(t *testing.T, f *securityKeyRemovalFixture) []byte {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	raw := mustContinuationCommandBytes(string(id))
	for _, sql := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a','identity.mfa.disable',decode(repeat('01',32),'hex'),1,decode('01','hex'))`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a','identity.mfa.disable')`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, sql, raw); err != nil {
			t.Fatal("disable command", err)
		}
	}
	return raw
}

// violated returns the CHECK an error names, or "".
func violated(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23514" {
		return pg.ConstraintName
	}
	return ""
}

// Rollout from a v57 database holding live factor-management proofs: the old
// CHECKs keep refusing a disable use through the expand and the validation,
// the cutover refuses to run before the new CHECKs are validated, and once
// it runs a disable use is admitted; a factor-management proof issued before
// the upgrade still removes the key afterwards.
func TestSecurityKeyDisableMigrationUpgradePostgres(t *testing.T) {
	f := newSecurityKeyRemovalFixture(t, false)
	f.addConfirmedTOTP(t)
	probe := f.proof(t, "upgrade-probe", f.target, 1)
	live := f.proof(t, "upgrade-live", f.target, 2)
	command := seedSecurityKeyDisableCommand(t, f)
	// Either old CHECK refuses a disable use; PostgreSQL names the first it
	// evaluates.
	oldCheck := map[string]bool{"security_key_factor_verifications_used_purpose_check": true, "security_key_factor_verifications_target_use": true}
	useAsDisable := func() error {
		t.Helper()
		_, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.security_key_factor_verifications SET used_command_id=$2,used_purpose='identity.mfa.disable',used_at=clock_timestamp() WHERE proof_id=$1`, string(probe.ID), command)
		return err
	}
	disableEffect := func(target *int16) error {
		t.Helper()
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		_, err = tx.Exec(f.ctx, `INSERT INTO identity_mfa.security_key_factor_update_effects(tenant_id,user_id,command_id,purpose,factor_id,before_authority,after_authority,active_before,active_after,proof_id,disable_target) VALUES('tenant-a','user-a',$1,'identity.mfa.disable',$2,1,2,2,1,$3,$4)`, command, string(f.target), string(probe.ID), target)
		return err
	}
	if got := violated(useAsDisable()); !oldCheck[got] {
		t.Fatal("the v57 schema did not refuse a disable use by its own CHECK", got)
	}
	if err := applySecurityKeyDisableStep(t, f.ctx, f.pool, securityKeyDisableExpandSQL); err != nil {
		t.Fatal("expand", err)
	}
	if got := violated(useAsDisable()); !oldCheck[got] {
		t.Fatal("the old CHECK stopped refusing a disable use after the expand", got)
	}
	if err := applySecurityKeyDisableStep(t, f.ctx, f.pool, securityKeyDisableCutoverSQL); err == nil {
		t.Fatal("the cutover dropped the old CHECKs before the new ones were validated")
	}
	if err := applySecurityKeyDisableStep(t, f.ctx, f.pool, securityKeyDisableValidateSQL); err != nil {
		t.Fatal("validate", err)
	}
	var validated int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM pg_catalog.pg_constraint WHERE contype='c' AND convalidated AND conname IN('security_key_factor_verifications_used_purpose_v2','security_key_factor_verifications_target_use_v2','security_key_factor_update_effects_purpose_v2','security_key_factor_update_effects_disable_target')`).Scan(&validated); err != nil || validated != 4 {
		t.Fatal("the new CHECKs were not all validated", validated, err)
	}
	if got := violated(useAsDisable()); !oldCheck[got] {
		t.Fatal("the old CHECK stopped refusing a disable use before the cutover", got)
	}
	if err := applySecurityKeyDisableStep(t, f.ctx, f.pool, securityKeyDisableCutoverSQL); err != nil {
		t.Fatal("cutover", err)
	}
	// The cutover restores the canonical names, validated, so the removal's
	// readiness (the Reference predicate, copied here) holds on an upgraded
	// database as on a v57 one.
	var canonical, v2 int
	var removalReady bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM pg_catalog.pg_constraint WHERE contype='c' AND convalidated AND (conrelid='identity_mfa.security_key_factor_verifications'::regclass AND conname IN('security_key_factor_verifications_used_purpose_check','security_key_factor_verifications_target_use') OR conrelid='identity_mfa.security_key_factor_update_effects'::regclass AND conname IN('security_key_factor_update_effects_purpose_check','security_key_factor_update_effects_disable_target'))),
 (SELECT count(*) FROM pg_catalog.pg_constraint WHERE conname LIKE 'security_key_factor_%_v2'),
 (SELECT count(*) FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('identity_mfa.security_key_factor_verifications') AND c.contype='c' AND c.convalidated
   AND c.conname IN('security_key_factor_verifications_target_format','security_key_factor_verifications_used_purpose_check','security_key_factor_verifications_one_record','security_key_factor_verifications_target_use'))=4
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('identity_mfa.security_key_factor_verifications') AND c.conname='security_key_factor_verifications_used_purpose_check'
   AND position('identity.mfa.factor-update' IN pg_catalog.pg_get_constraintdef(c.oid))>0 AND position('identity.mfa.disable' IN pg_catalog.pg_get_constraintdef(c.oid))>0)
 AND pg_catalog.to_regclass('identity_mfa.security_key_factor_update_effects') IS NOT NULL`).Scan(&canonical, &v2, &removalReady); err != nil {
		t.Fatal(err)
	}
	if canonical != 4 || v2 != 0 || !removalReady {
		t.Fatal("the cutover did not restore the canonical validated names", canonical, v2, removalReady)
	}
	if got := violated(disableEffect(nil)); got != "security_key_factor_update_effects_disable_target" {
		t.Fatal("a disable effect without its target was admitted", got)
	}
	one := int16(1)
	if err := disableEffect(&one); err != nil {
		t.Fatal("a disable effect with its target was refused after the cutover", err)
	}
	if err := useAsDisable(); err != nil {
		t.Fatal("a disable use was refused after the cutover", err)
	}
	out, err := f.remove(t, "upgrade-remove", f.target, 2, live)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a factor-management proof issued before the upgrade no longer removes the key", err)
	}
}

// A disable step-up binds the key it disables: the proof row names the
// target and no organization, its signed record carries the disable purpose
// and target, and the purpose needs its selection.
func TestSecurityKeyStepUpDisableBindsTheTargetPostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixtureSelecting(t, true, false, true)
	installSecurityKeyFactorUpdateEffects(t, f.ctx, f.pool)
	installSecurityKeyDisableStorage(t, f.ctx, f.pool)
	target := f.factorID(t)
	options, challenge, err := f.optionsFor(t, "disable-options", mfa.SecurityKeyDisablePurpose, target)
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("disable options were refused", err)
	}
	verified, err := f.verifyFor(t, "disable-verify", options.CommandID, mfa.SecurityKeyDisablePurpose, target, f.assertion(t, challenge, 1, 0x05))
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the disable verify did not commit", err)
	}
	proof := verified.StepUpProof.Bindings()
	if proof.Proof.Purpose != mfa.SecurityKeyDisablePurpose || proof.Action != string(mfa.SecurityKeyDisablePurpose) {
		t.Fatal("the proof is not a disable proof", proof.Proof.Purpose)
	}
	var organization *string
	var stored string
	var wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT organization_id,target_factor_id,record FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1`, string(proof.Proof.ID)).Scan(&organization, &stored, &wire); err != nil {
		t.Fatal(err)
	}
	record, err := decodeSecurityKeyFactorVerificationRecord(proof.Proof.ID, "tenant-a", "user-a", wire)
	if organization != nil || stored != string(target) || err != nil || record.TargetFactorID != string(target) || record.OrganizationID != "" {
		t.Fatal("the disable proof does not bind exactly its target", err)
	}
}

// Disable proofs need their selection: without it the purpose is refused
// before anything is written.
func TestSecurityKeyStepUpDisableNeedsSelectionPostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixtureSelecting(t, true, true, false)
	var refused identity.ForbiddenError
	if _, _, err := f.optionsFor(t, "disable-unselected", mfa.SecurityKeyDisablePurpose, f.factorID(t)); !errors.As(err, &refused) {
		t.Fatal("an unselected disable step-up was admitted", err)
	}
	var commands int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose='identity.mfa.security-key-step-up-options'`).Scan(&commands); err != nil || commands != 0 {
		t.Fatal("an unselected disable step-up wrote a command", commands, err)
	}
}

// installSecurityKeyFactorUpdateEffects applies the removal effect storage.
func installSecurityKeyFactorUpdateEffects(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	if err := applySecurityKeyDisableStep(t, ctx, pool, securityKeyFactorUpdateEffectsSQL); err != nil {
		t.Fatal("removal effect storage", err)
	}
}
