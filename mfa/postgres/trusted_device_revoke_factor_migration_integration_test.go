//go:build integration

package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestTrustedDeviceRevokeFactorMigrationAdmitsExactPurposeAfterCutoverPostgres(t *testing.T) {
	ctx, pool, _ := newOAuthSigninFactorStore(t)
	base := trustedDeviceRevokeFactorPredecessor()
	prior, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The common store already installs the native factor-authority prefix.
	for _, migration := range prior[1:] {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install complete existing proof-purpose history", err)
		}
	}
	seedContext, stopSeed := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(stopSeed)
	seedForeignPasskeyChallengeFactor(t, seedContext, pool, "tenant-a", "device-owner", time.Now().UTC().Truncate(time.Microsecond))
	t.Cleanup(func() {
		if _, err := pool.Raw().Exec(seedContext, `DELETE FROM identity_mfa.factor_verifications WHERE tenant_id='tenant-a' AND user_id='device-owner'`); err != nil {
			t.Error("remove task-owned proof fixtures", err)
		}
	})
	var factorID string
	if err := pool.Raw().QueryRow(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id='tenant-a' AND user_id='device-owner'`).Scan(&factorID); err != nil {
		t.Fatal(err)
	}
	useProof := func(t *testing.T, purpose string, allowed bool) {
		t.Helper()
		proof, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		consumer, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		for _, command := range []struct{ id, purpose string }{{string(proof), "identity.mfa.totp-verify"}, {string(consumer), purpose}} {
			raw := mustContinuationCommandBytes(command.id)
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,'tenant-a',$2,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, command.purpose); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,'tenant-a',$2)`, raw, command.purpose); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.factor_verifications(proof_id,tenant_id,user_id,factor_id,enrollment_version,factor_authority_version,command_id,purpose,record)
VALUES($1,'tenant-a','device-owner',$2,1,1,$3,'identity.mfa.totp-verify',decode('01','hex'))`, string(proof), factorID, mustContinuationCommandBytes(string(proof))); err != nil {
			t.Fatal("insert retained original proof fixture", err)
		}
		const consume = `UPDATE identity_mfa.factor_verifications SET used_command_id=$2,used_purpose=$3,used_at=now()
WHERE proof_id=$1 AND used_command_id IS NULL AND used_purpose IS NULL AND used_at IS NULL`
		first, err := pool.Raw().Exec(ctx, consume, string(proof), mustContinuationCommandBytes(string(consumer)), purpose)
		if !allowed {
			var check *pgconn.PgError
			if !errors.As(err, &check) || check.Code != "23514" {
				t.Fatal("proof-purpose CHECK did not deny sibling or premature consumption", purpose, err)
			}
			return
		}
		if err != nil || first.RowsAffected() != 1 {
			t.Fatal("exact existing proof use was rejected", purpose, err)
		}
		second, err := pool.Raw().Exec(ctx, consume, string(proof), mustContinuationCommandBytes(string(consumer)), purpose)
		if err != nil || second.RowsAffected() != 0 {
			t.Fatal("used proof became consumable again", purpose, err)
		}
	}
	oldPurposes := []string{"identity.mfa.recovery-regenerate", "identity.mfa.factor-update", "identity.mfa.disable", "identity.email.change-request"}
	for _, purpose := range oldPurposes {
		useProof(t, purpose, true)
	}
	const retainedRows = `SELECT jsonb_agg(to_jsonb(v) ORDER BY proof_id)::text FROM identity_mfa.factor_verifications v WHERE used_command_id IS NOT NULL`
	var before string
	if err := pool.Raw().QueryRow(ctx, retainedRows).Scan(&before); err != nil {
		t.Fatal(err)
	}
	useProof(t, "identity.mfa.trusted-device-revoke", false)
	history, err := (TrustedDeviceRevokeFactorMigrationSource{Base: base, Version: 9, ValidationVersion: 10, CutoverVersion: 11}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for stage, migration := range history[len(prior):] {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("apply separately transactional proof-purpose stage", stage, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		constraint := "factor_verifications_device_revoke_purpose_v1"
		if stage == 2 {
			constraint = "factor_verifications_used_purpose_check"
		}
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint
WHERE conrelid='identity_mfa.factor_verifications'::regclass AND conname=$1`, constraint).Scan(&validated); err != nil || validated != (stage > 0) {
			t.Fatal("proof-purpose scan did not stay in its separate validation stage", stage, err)
		}
		if stage < 2 {
			useProof(t, "identity.mfa.trusted-device-revoke", false)
		}
	}
	var after string
	if err := pool.Raw().QueryRow(ctx, retainedRows).Scan(&after); err != nil || after != before {
		t.Fatal("migration rewrote original consumed proof history", err)
	}
	for _, purpose := range append(oldPurposes, "identity.mfa.trusted-device-revoke") {
		useProof(t, purpose, true)
	}
	for _, purpose := range []string{"identity.mfa.trusted-device-revoke.extra", "identity.mfa.trusted-device-use", "identity.mfa.enable", "identity.admin.mfa-reset", "identity.email.change-confirm"} {
		useProof(t, purpose, false)
	}
}
