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

func TestUserAnonymizeTOTPURIOutputStageAndRetry(t *testing.T) {
	ctx, pool, scope, key := totpURIOutputMigrationDatabase(t)
	installTOTPURIOutputMigration(t, ctx, pool)
	original := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
	selection := UserAnonymizeTOTPURIOutputSelection{
		Contract: testUserAnonymizeContracts()[anonymizeFactorOwner], RetentionPolicyVersion: 7,
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin enrolled URI lifecycle fixture", err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	stage := func(tx pgx.Tx, want UserAnonymizeTOTPURIOutputStatus) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if result, err := StageUserAnonymizeTOTPURIOutputErasure(call, tx, scope, original, selection); err != nil || result.Status != want {
			t.Fatalf("URI disposition returned status %d, want %d: %v", result.Status, want, err)
		}
	}
	output := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}) bool {
		t.Helper()
		var generated bool
		if err := q.QueryRow(ctx, `SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1`, key).Scan(&generated); err != nil {
			t.Fatal("observe original URI custody", err)
		}
		return generated
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("place a subsequent lawful hold", err)
	}
	tx := begin()
	stage(tx, UserAnonymizeTOTPURIOutputHeld)
	if err := tx.Commit(ctx); err != nil || !output(pool.Raw()) {
		t.Fatal("held URI disposition changed original custody", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the subsequent hold", err)
	}
	tx = begin()
	stage(tx, UserAnonymizeTOTPURIOutputStaged)
	if output(tx) || tx.Rollback(ctx) != nil || !output(pool.Raw()) {
		t.Fatal("URI erasure did not stay inside the borrowing transaction")
	}
	tx = begin()
	stage(tx, UserAnonymizeTOTPURIOutputStaged)
	if err := tx.Commit(ctx); err != nil || output(pool.Raw()) {
		t.Fatal("commit the original URI output erasure", err)
	}
	tx = begin()
	stage(tx, UserAnonymizeTOTPURIOutputStaged)
	op := totpURIOutputOperation()
	claim := claimRequest{commandID: original, tenant: scope.TenantID, purpose: totpURIOutputPurpose, feature: &op}
	if err := tx.QueryRow(ctx, `SELECT safe_fields FROM identity.identity_command_id_claims
 WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(scope.TenantID), totpURIOutputPurpose, key).Scan(&claim.safeFields); err != nil {
		t.Fatal("load original replay claim custody", err)
	}
	defer clear(claim.safeFields)
	call, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	replay, err := reservePreparationJournal(call, tx, claim, claimReplay, [16]byte{1}, time.Second, 4)
	if err != nil || replay.journal.disposition != journalTerminal || replay.journal.result == nil || replay.journal.result.Outcome != identity.CommitOutcomeCommitted ||
		replay.generate || replay.output != nil {
		t.Fatal("terminal URI replay failed to preserve the original receipt without output", err)
	}
}
