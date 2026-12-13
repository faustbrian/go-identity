//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeTOTPStepUpOutputStageAndReplay(t *testing.T) {
	ctx, pool, scope, key := totpStepUpOutputMigrationDatabase(t)
	original := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
	selection := UserAnonymizeTOTPStepUpOutputSelection{
		Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7,
	}
	type snapshot struct {
		hasOutput, hasGeneration bool
		retained                 string
	}
	observe := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) snapshot {
		t.Helper()
		var observed snapshot
		err := q.QueryRow(ctx, `SELECT c.preparation_ciphertext IS NOT NULL,c.preparation_ciphertext_generation IS NOT NULL,
 encode(sha256(convert_to(jsonb_build_array(
  to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
   'totp_stepup_output_erased_cascade_id','totp_stepup_output_erased_generation'],to_jsonb(k),to_jsonb(v)
 )::text,'UTF8')),'hex')
 FROM identity.commands c JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 JOIN identity_mfa.factor_verifications v USING(tenant_id,purpose,command_id)
 WHERE c.tenant_id=$1 AND c.purpose='identity.mfa.totp-verify' AND c.command_id=$2 AND v.user_id=$3`,
			string(scope.TenantID), key, string(scope.UserID)).Scan(&observed.hasOutput, &observed.hasGeneration, &observed.retained)
		if err != nil || len(observed.retained) != 64 {
			t.Fatal("observe original custody and signed verification without returning either material", err)
		}
		return observed
	}
	before := observe(pool.Raw())
	if !before.hasOutput || !before.hasGeneration {
		t.Fatal("fixture did not retain the native step-up preparation pair")
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin borrowed TOTP step-up disposition", err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	stage := func(tx pgx.Tx, id identity.CommandID, want UserAnonymizeTOTPStepUpOutputStatus) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		got, err := StageUserAnonymizeTOTPStepUpOutputErasure(call, tx, scope, id, selection)
		if err != nil || got.Status != want {
			t.Fatalf("TOTP step-up disposition status %d, want %d: %v", got.Status, want, err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("place a subsequent lawful hold", err)
	}
	tx := begin()
	stage(tx, original, UserAnonymizeTOTPStepUpOutputHeld)
	if err := tx.Commit(ctx); err != nil || observe(pool.Raw()) != before {
		t.Fatal("held disposition changed the original or required uninstalled storage", err)
	}
	history, err := (UserAnonymizeTOTPStepUpOutputMigrationSource{Version: 24, ValidationVersion: 25}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		tx := begin()
		if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install selected TOTP step-up output history", step.Name(), err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit selected TOTP step-up output history", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the subsequent hold", err)
	}
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	after := snapshot{retained: before.retained}
	tx = begin()
	stage(tx, missing, UserAnonymizeTOTPStepUpOutputAbsent)
	stage(tx, original, UserAnonymizeTOTPStepUpOutputStaged)
	if observe(tx) != after || tx.Rollback(ctx) != nil || observe(pool.Raw()) != before {
		t.Fatal("step-up erasure did not stay inside the borrowing transaction")
	}
	tx = begin()
	stage(tx, original, UserAnonymizeTOTPStepUpOutputStaged)
	if err := tx.Commit(ctx); err != nil || observe(pool.Raw()) != after {
		t.Fatal("commit the original step-up output erasure without changing the verification", err)
	}
	tx = begin()
	stage(tx, original, UserAnonymizeTOTPStepUpOutputStaged)
	op := totpStepUpOutputOperation()
	claim := claimRequest{commandID: original, tenant: scope.TenantID, purpose: totpStepUpOutputPurpose, feature: &op}
	if err := tx.QueryRow(ctx, `SELECT safe_fields FROM identity.identity_command_id_claims
 WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(scope.TenantID), totpStepUpOutputPurpose, key).Scan(&claim.safeFields); err != nil {
		t.Fatal("load original replay claim custody", err)
	}
	defer clear(claim.safeFields)
	call, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	replay, err := reservePreparationJournal(call, tx, claim, claimReplay, [16]byte{1}, time.Second, 4)
	if err != nil || replay.journal.disposition != journalTerminal || replay.journal.result == nil ||
		replay.journal.result.Outcome != identity.CommitOutcomeCommitted || replay.generate || replay.output != nil {
		t.Fatal("terminal step-up replay failed to preserve the original receipt without output", err)
	}
}
