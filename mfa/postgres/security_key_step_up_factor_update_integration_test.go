//go:build integration

package mfapostgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

// A factor-management step-up binds its target factor: the proof row names
// the target and no organization, its signed record carries the target, a
// verify naming another factor is refused with nothing consumed, and the
// storage refuses using the proof for an owner action.
func TestSecurityKeyStepUpFactorUpdateBindsTheTargetPostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixture(t)
	target := f.factorID(t)
	options, challenge, err := f.optionsFactor(t, "factor-update-options", target)
	if err != nil || options.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("factor-management options were refused", err)
	}
	before := f.state(t, options.CommandID)
	var denied identity.ProofDeniedError
	if out, err := f.verifyFactor(t, "factor-update-other", options.CommandID, "AAAAAAAAAAAAAAAAAAAAAQ", f.assertion(t, challenge, 1, 0x05)); !errors.As(err, &denied) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a verify naming another factor was not refused definitely", err)
	}
	if got := f.state(t, options.CommandID); got != before {
		t.Fatal("a verify naming another factor wrote", before, got)
	}
	verified, err := f.verifyFactor(t, "factor-update-verify", options.CommandID, target, f.assertion(t, challenge, 1, 0x05))
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the factor-management verify did not commit", err)
	}
	proof := verified.StepUpProof.Bindings()
	if proof.Proof.Purpose != mfa.SecurityKeyFactorUpdatePurpose || proof.Action != string(mfa.SecurityKeyFactorUpdatePurpose) {
		t.Fatal("the proof is not a factor-management proof", proof.Proof.Purpose)
	}
	var organization *string
	var stored string
	var wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT organization_id,target_factor_id,record FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1`, string(proof.Proof.ID)).Scan(&organization, &stored, &wire); err != nil {
		t.Fatal(err)
	}
	if organization != nil || stored != string(target) {
		t.Fatal("the proof row does not bind exactly its target", organization, stored)
	}
	record, err := decodeSecurityKeyFactorVerificationRecord(proof.Proof.ID, "tenant-a", "user-a", wire)
	if err != nil || record.TargetFactorID != string(target) || record.OrganizationID != "" {
		t.Fatal("the signed record does not carry exactly its target", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.security_key_factor_verifications SET used_purpose='identity.organization.archive',used_command_id=command_id,used_at=now() WHERE proof_id=$1`, string(proof.Proof.ID)); err == nil {
		t.Fatal("storage admitted an owner action using a factor-management proof")
	}
}

// Factor-management proofs need their selection: without it the purpose is
// refused before anything is written.
func TestSecurityKeyStepUpFactorUpdateNeedsSelectionPostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixtureWith(t, true, false)
	var refused identity.ForbiddenError
	if _, _, err := f.optionsFactor(t, "factor-update-unselected", f.factorID(t)); !errors.As(err, &refused) {
		t.Fatal("an unselected factor-management step-up was admitted", err)
	}
	var proofs int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE purpose='identity.mfa.security-key-step-up-options'`).Scan(&proofs); err != nil || proofs != 0 {
		t.Fatal("an unselected factor-management step-up wrote a command", proofs, err)
	}
}

// Rollout: on the v54 schema the current code still issues and stores an
// owner action proof; v55 and v56 then apply over that row, and a
// factor-management proof follows.
func TestSecurityKeyStepUpTargetMigrationUpgradePostgres(t *testing.T) {
	f := newSecurityKeyStepUpFixtureWith(t, false, true)
	options, challenge, err := f.options(t, "upgrade-owner-options", "identity.organization.archive", "organization-a")
	if err != nil {
		t.Fatal(err)
	}
	if verified, err := f.verify(t, "upgrade-owner-verify", options.CommandID, "identity.organization.archive", "organization-a", f.assertion(t, challenge, 1, 0x05)); err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("an owner action proof failed on the v54 schema", err)
	}
	installSecurityKeyStepUpTargets(t, f.ctx, f.pool)
	var valid int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='identity_mfa.security_key_factor_verifications'::regclass AND convalidated AND conname IN('security_key_factor_verifications_used_purpose_check','security_key_factor_verifications_one_record','security_key_factor_verifications_target_use','security_key_factor_verifications_target_format')`).Scan(&valid); err != nil || valid != 4 {
		t.Fatal("the v56 constraints are not validated over the existing row", valid, err)
	}
	target := f.factorID(t)
	factorOptions, factorChallenge, err := f.optionsFactor(t, "upgrade-factor-options", target)
	if err != nil {
		t.Fatal(err)
	}
	if verified, err := f.verifyFactor(t, "upgrade-factor-verify", factorOptions.CommandID, target, f.assertion(t, factorChallenge, 2, 0x05)); err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a factor-management proof failed after the upgrade", err)
	}
}
