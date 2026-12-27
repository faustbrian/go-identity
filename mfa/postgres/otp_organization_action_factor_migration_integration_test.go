//go:build integration

package mfapostgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgconn"
)

// The OTP organization proof purposes stay unusable until the cutover, the
// old CHECK keeps holding every earlier purpose through expansion and
// validation, and no consumed history is rewritten.
func TestOTPOrganizationActionFactorMigrationAdmitsPurposesAfterCutoverPostgres(t *testing.T) {
	base := OTPRecoveryRegenerationMigrationSource{Base: OTPDisableMigrationSource{Base: otpReplacementNativeRemovalHistory(), Version: 20}, Version: 26, ValidationVersion: 27}
	f := newSSOOIDCJITFactorMigrationFixture(t, base)
	insertOTPReplacementRetainedRows(t, f, true)
	var factorID string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT factor_id FROM identity_mfa.otp_factors WHERE tenant_id='tenant-a' AND user_id='replacement-rollout-rename'`).Scan(&factorID); err != nil {
		t.Fatal(err)
	}
	useProof := func(t *testing.T, purpose string, allowed bool) {
		t.Helper()
		var proof, consumer string
		for _, id := range []*string{&proof, &consumer} {
			command, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			*id = string(command)
		}
		for _, command := range []struct{ id, purpose string }{{proof, "identity.mfa.otp-verify"}, {consumer, purpose}} {
			raw := mustContinuationCommandBytes(command.id)
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, command.purpose); err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, raw, command.purpose); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.otp_factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
VALUES($1,'tenant-a','replacement-rollout-rename',$2,1,1,$3,'identity.mfa.otp-verify',decode('01','hex'))`, proof, factorID, mustContinuationCommandBytes(proof)); err != nil {
			t.Fatal("insert retained original OTP proof fixture", err)
		}
		const consume = `UPDATE identity_mfa.otp_factor_verifications SET used_command_id=$2,used_purpose=$3,used_at=now()
WHERE proof_id=$1 AND used_command_id IS NULL AND used_purpose IS NULL AND used_at IS NULL`
		first, err := f.pool.Raw().Exec(f.ctx, consume, proof, mustContinuationCommandBytes(consumer), purpose)
		if !allowed {
			var check *pgconn.PgError
			if !errors.As(err, &check) || check.Code != "23514" {
				t.Fatal("OTP proof-purpose CHECK did not deny a foreign or premature use", purpose, err)
			}
			return
		}
		if err != nil || first.RowsAffected() != 1 {
			t.Fatal("an admitted OTP proof use was rejected", purpose, err)
		}
		second, err := f.pool.Raw().Exec(f.ctx, consume, proof, mustContinuationCommandBytes(consumer), purpose)
		if err != nil || second.RowsAffected() != 0 {
			t.Fatal("a used OTP proof became consumable again", purpose, err)
		}
	}
	oldPurposes := []string{"identity.mfa.factor-update", "identity.mfa.disable", "identity.mfa.recovery-regenerate"}
	organizationPurposes := []string{"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"}
	for _, purpose := range oldPurposes {
		useProof(t, purpose, true)
	}
	// The rows consumed before the migration must survive it byte for byte.
	const retainedRows = `SELECT jsonb_agg(to_jsonb(v) ORDER BY proof_id)::text FROM identity_mfa.otp_factor_verifications v WHERE used_command_id IS NOT NULL AND proof_id=ANY($1)`
	var consumed []string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT array_agg(proof_id) FROM identity_mfa.otp_factor_verifications WHERE used_command_id IS NOT NULL`).Scan(&consumed); err != nil || len(consumed) < len(oldPurposes) {
		t.Fatal("consumed OTP proof fixtures", len(consumed), err)
	}
	var before string
	if err := f.pool.Raw().QueryRow(f.ctx, retainedRows, consumed).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, purpose := range organizationPurposes {
		useProof(t, purpose, false)
	}
	prior, err := base.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	history, err := (OTPOrganizationActionFactorMigrationSource{Base: base, Version: 43, ValidationVersion: 44, CutoverVersion: 45}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for stage, migration := range history[len(prior):] {
		applyOTPReplacementMigration(t, f, migration)
		constraint := "otp_factor_verifications_organization_action_purpose_v1"
		if stage == 2 {
			constraint = "otp_factor_verifications_used_purpose_check"
		}
		var validated bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convalidated FROM pg_catalog.pg_constraint
WHERE conrelid='identity_mfa.otp_factor_verifications'::regclass AND conname=$1`, constraint).Scan(&validated); err != nil || validated != (stage > 0) {
			t.Fatal("OTP proof-purpose scan did not stay in its separate validation stage", stage, err)
		}
		if stage < 2 {
			// Before the cutover the old CHECK still holds: earlier purposes
			// stay usable and the organization purposes stay refused.
			useProof(t, "identity.mfa.disable", true)
			useProof(t, "identity.organization.archive", false)
		}
	}
	var after string
	if err := f.pool.Raw().QueryRow(f.ctx, retainedRows, consumed).Scan(&after); err != nil || after != before {
		t.Fatal("migration rewrote consumed OTP proof history", err)
	}
	for _, purpose := range append(oldPurposes, organizationPurposes...) {
		useProof(t, purpose, true)
	}
	for _, purpose := range []string{"identity.organization.update", "identity.email.change-request", "identity.mfa.trusted-device-revoke", "identity.mfa.enable"} {
		useProof(t, purpose, false)
	}
}
