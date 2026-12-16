//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Kernel custody fixture, not an authenticated primary or usable signed proof.
// The MFA module's real producer must also exercise this kernel disposition.
func TestUserAnonymizeTrustedDeviceRevokeOutputStageRollbackAndReplay(t *testing.T) {
	ctx, pool, scope, proofKey := totpStepUpOutputMigrationDatabase(t)
	_, original, observed := trustedDeviceRevokeOutputObservation(t, scope.TenantID, scope.UserID)
	key, _ := base64.RawURLEncoding.DecodeString(string(original))
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity_mfa.factor_verifications DROP CONSTRAINT factor_verifications_used_purpose_check;
INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.trusted-device-revoke',$3,1,$4);
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,
 result_version,terminal_class,result,terminal_at,command_plan,preparation_profile,preparation_started_generation,preparation_ciphertext_generation,preparation_ciphertext,preparation_declaration)
 VALUES($1,$2,'identity.mfa.trusted-device-revoke','committed',3,3,$1,now(),now(),now(),now(),1,'committed',$5,now(),$6,4,2,2,decode(repeat('5d',64),'hex'),$6);
UPDATE identity_mfa.factor_verifications SET used_command_id=$1,used_purpose='identity.mfa.trusted-device-revoke',used_at=now() WHERE command_id=$7;
CREATE TABLE identity_mfa.trusted_devices(tenant_id text,user_id text,device_id text,state text,
 revoked_command_id bytea,revoked_purpose text,revocation_authority_version numeric);
CREATE INDEX mfa_trusted_device_revoked_command_scope ON identity_mfa.trusted_devices(tenant_id,user_id,revoked_command_id,device_id) WHERE state='revoked' AND revoked_command_id IS NOT NULL;
INSERT INTO identity_mfa.trusted_devices VALUES($2,$8,'retained-device','revoked',$1,'identity.mfa.trusted-device-revoke',1);`,
		pgx.QueryExecModeSimpleProtocol, key, string(scope.TenantID), observed.fingerprint, observed.scope, observed.result, observed.plan, proofKey, string(scope.UserID)); err != nil {
		t.Fatal("prepare exact original revoke custody", err)
	}
	history, err := (UserAnonymizeTrustedDeviceRevokeOutputMigrationSource{Version: 24, ValidationVersion: 25}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	type snapshot struct {
		output   bool
		retained string
	}
	observe := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) snapshot {
		t.Helper()
		var value snapshot
		if err := q.QueryRow(ctx, `SELECT c.preparation_ciphertext IS NOT NULL,
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','trusted_device_revoke_output_erased_cascade_id','trusted_device_revoke_output_erased_generation'],to_jsonb(k),to_jsonb(v),to_jsonb(d))::text,'UTF8')),'hex')
 FROM identity.commands c JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 JOIN identity_mfa.factor_verifications v ON (v.tenant_id,v.used_purpose,v.used_command_id)=(c.tenant_id,c.purpose,c.command_id)
 JOIN identity_mfa.trusted_devices d ON (d.tenant_id,d.revoked_purpose,d.revoked_command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE c.tenant_id=$1 AND c.command_id=$2`, string(scope.TenantID), key).Scan(&value.output, &value.retained); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := observe(pool.Raw())
	if !before.output {
		t.Fatal("regression fixture lacks retained original output")
	}
	selection := UserAnonymizeTrustedDeviceRevokeOutputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7}
	stage := func(tx pgx.Tx, want UserAnonymizeTrustedDeviceRevokeOutputStatus) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		got, err := StageUserAnonymizeTrustedDeviceRevokeOutputErasure(call, tx, scope, original, selection)
		if err != nil || got.Status != want {
			t.Fatal("exact native output disposition", got, err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("place subsequent hold", err)
	}
	held, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rollbackPreparation(held) })
	stage(held, UserAnonymizeTrustedDeviceRevokeOutputHeld)
	if err := held.Commit(ctx); err != nil || observe(pool.Raw()) != before {
		t.Fatal("held output disposition changed original custody", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release subsequent hold", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rollbackPreparation(tx) })
	stage(tx, UserAnonymizeTrustedDeviceRevokeOutputStaged)
	after := observe(tx)
	if after.output || after.retained != before.retained {
		t.Fatal("output retained or original proof/receipt/tombstone changed")
	}
	if err := tx.Rollback(ctx); err != nil || observe(pool.Raw()) != before {
		t.Fatal("borrowed rollback lost original output", err)
	}
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rollbackPreparation(tx) })
	stage(tx, UserAnonymizeTrustedDeviceRevokeOutputStaged)
	if err := tx.Commit(ctx); err != nil || observe(pool.Raw()) != after {
		t.Fatal("commit did not dispose exact copied output", err)
	}
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rollbackPreparation(tx) })
	stage(tx, UserAnonymizeTrustedDeviceRevokeOutputStaged)
	op := trustedDeviceRevokeOutputOperation()
	replay, err := reservePreparationJournal(ctx, tx, claimRequest{commandID: original, tenant: scope.TenantID, purpose: trustedDeviceRevokeOutputPurpose, feature: &op, safeFields: observed.scope}, claimReplay, [16]byte{1}, time.Second, 4)
	if err != nil || replay.journal.disposition != journalTerminal || replay.journal.result == nil || replay.generate || replay.output != nil {
		t.Fatal("disposed output lost credential-free terminal recovery", err)
	}
}
