//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// Reuse the exact persisted activation-origin fixture. This is kernel journal
// proof, not an authenticated confirmation or the OTP owner's consumer envelope;
// the genuine Reference witness separately covers those native producers.
func TestUserAnonymizeOTPEnrollmentConfirmationOutputTerminalReplay(t *testing.T) {
	ctx, pool, scope, command, plan := otpEnrollmentConfirmationOutputDatabase(t)
	spec, _ := command.Feature()
	claim, err := prepareClaim(command, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(spec.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	if plan.OTP == nil || plan.OTP.Mode != OTPConsume || spec.Operation != otpEnrollmentConfirmationOutputOperation() {
		t.Fatal("fixture must retain the exact confirmation operation and final consuming OTP plan")
	}
	var originalReceipt []byte
	var distinctDeclaration bool
	if err := pool.Raw().QueryRow(ctx, `SELECT result,preparation_declaration<>command_plan FROM identity.commands
 WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(scope.TenantID), spec.Operation.OperationID, key).Scan(&originalReceipt, &distinctDeclaration); err != nil || !distinctDeclaration {
		t.Fatal("original confirmation lost its distinct declaration or receipt", err)
	}
	defer clear(originalReceipt)
	type snapshot struct {
		retained           string
		output             bool
		predecessorMarkers int
	}
	observe := func(reader interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) snapshot {
		t.Helper()
		var got snapshot
		if err := reader.QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(c)-ARRAY['otp_enrollment_confirmation_output_erased_cascade_id','otp_enrollment_confirmation_output_erased_generation',
 'trusted_device_revoke_output_erased_cascade_id','trusted_device_revoke_output_erased_generation',
 'otp_active_output_erased_cascade_id','otp_active_output_erased_generation',
 'otp_enrollment_send_output_erased_cascade_id','otp_enrollment_send_output_erased_generation']
 -CASE WHEN command_id=$1 THEN ARRAY['preparation_ciphertext','preparation_ciphertext_generation'] ELSE ARRAY[]::text[] END ORDER BY command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY command_id) FROM identity.identity_command_id_claims k),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity.request_key_mappings r),
 (SELECT jsonb_agg(to_jsonb(f) ORDER BY factor_id) FROM identity_mfa.otp_factors f),
 (SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id) FROM identity.user_anonymize_cascades a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY ordinal) FROM identity.user_anonymize_consumers m))::text,'UTF8')),'hex'),
 (SELECT preparation_ciphertext IS NOT NULL AND preparation_ciphertext_generation IS NOT NULL FROM identity.commands WHERE command_id=$1),
 (SELECT count(*) FROM identity.commands c WHERE num_nonnulls(
  to_jsonb(c)->>'trusted_device_revoke_output_erased_cascade_id',to_jsonb(c)->>'trusted_device_revoke_output_erased_generation',
  to_jsonb(c)->>'otp_active_output_erased_cascade_id',to_jsonb(c)->>'otp_active_output_erased_generation',
  to_jsonb(c)->>'otp_enrollment_send_output_erased_cascade_id',to_jsonb(c)->>'otp_enrollment_send_output_erased_generation')<>0)`,
			key).Scan(&got.retained, &got.output, &got.predecessorMarkers); err != nil || len(got.retained) != 64 {
			t.Fatal("observe original consuming plan, receipt, input, activation and admission custody", err)
		}
		return got
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	before := observe(pool.Raw())
	if !before.output || before.predecessorMarkers != 0 {
		t.Fatal("fixture did not retain the original duplicate generated output")
	}
	for _, selected := range []struct {
		source     migrations.Source
		constraint string
	}{
		{UserAnonymizeTrustedDeviceRevokeOutputMigrationSource{Version: 20, ValidationVersion: 21}, "identity_trusted_device_revoke_output_disposition_shape"},
		{UserAnonymizeOTPActiveOutputMigrationSource{Version: 22, ValidationVersion: 23}, "identity_otp_active_output_disposition_shape"},
		{UserAnonymizeOTPEnrollmentSendOutputMigrationSource{Version: 24, ValidationVersion: 25}, "identity_otp_enrollment_send_output_disposition_shape"},
		{UserAnonymizeOTPEnrollmentConfirmationOutputMigrationSource{Version: 26, ValidationVersion: 27}, "identity_otp_enrollment_confirmation_output_disposition_shape"},
	} {
		history, err := selected.source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i, step := range history {
			tx := begin()
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install exact selected history", step.Name(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var validated bool
			if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.commands'::regclass AND conname=$1`, selected.constraint).Scan(&validated); err != nil || validated != (i == 1) || observe(pool.Raw()) != before {
				t.Fatal("expansion/validation changed custody or did not commit separately", step.Name(), err)
			}
		}
	}
	selection := UserAnonymizeOTPEnrollmentConfirmationOutputSelection{Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7}
	stage := func(tx pgx.Tx, want UserAnonymizeOTPEnrollmentConfirmationOutputStatus) {
		t.Helper()
		got, err := StageUserAnonymizeOTPEnrollmentConfirmationOutputErasure(ctx, tx, scope, spec.Binding.CommandID, selection)
		if err != nil || got.Status != want {
			t.Fatal("dispose only the exact admitted confirmation duplicate", got.Status, err)
		}
	}
	held := begin()
	if _, err := held.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	heldBefore := observe(held)
	stage(held, UserAnonymizeOTPEnrollmentConfirmationOutputHeld)
	if observe(held) != heldBefore {
		t.Fatal("current legal hold changed the original confirmation custody")
	}
	if err := held.Rollback(ctx); err != nil || observe(pool.Raw()) != before {
		t.Fatal("rollback of the current hold changed original custody", err)
	}
	after := snapshot{retained: before.retained}
	for _, commit := range []bool{false, true, true} {
		tx := begin()
		stage(tx, UserAnonymizeOTPEnrollmentConfirmationOutputStaged)
		stage(tx, UserAnonymizeOTPEnrollmentConfirmationOutputStaged)
		if observe(tx) != after {
			t.Fatal("duplicate erasure changed the consuming plan, declaration, original receipt or native attribution")
		}
		if !commit {
			if err := tx.Rollback(ctx); err != nil || observe(pool.Raw()) != before {
				t.Fatal("borrowed rollback lost original generated custody", err)
			}
			continue
		}
		if err := tx.Commit(ctx); err != nil || observe(pool.Raw()) != after {
			t.Fatal("committed duplicate erasure or retry changed retained custody", err)
		}
		recovery := begin()
		got, err := reservePreparationJournal(ctx, recovery, claim, claimReplay, [16]byte{1}, time.Second, 4)
		if err != nil || got.journal.disposition != journalTerminal || got.journal.result == nil || got.generate || got.output != nil || got.outputGeneration != 0 || got.journal.generation != 3 || got.journal.attempt != 3 {
			t.Fatal("disposed confirmation lost terminal reservation or allowed regeneration", err)
		}
		encoded, err := encodeJournalResult(claim, *got.journal.result)
		if err != nil || !bytes.Equal(encoded, originalReceipt) {
			clear(encoded)
			t.Fatal("terminal reservation changed its exact original confirmation receipt", err)
		}
		clear(encoded)
		if observe(recovery) != after {
			t.Fatal("terminal reservation changed retained confirmation custody")
		}
		if err := recovery.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
