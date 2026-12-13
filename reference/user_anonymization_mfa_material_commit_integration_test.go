//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5/pgconn"
)

// Run after the fixture's hold release and before successful output disposal.
// A deferred constraint lets native staging succeed and fails only at commit.
func proveReferenceMFAMaterialCommitFailure(t *testing.T, ctx context.Context, f liveStores,
	worker *reference.UserAnonymizationMFAMaterialWorker, admitted identity.CommandResult,
	origin referenceNativeRecoveryRegenerationOrigin, config *reference.UserAnonymizationConfiguration,
) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if worker == nil || config == nil || admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil ||
		!receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		admitted.Binding.UserID == "" || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) ||
		origin.query.OperationID != "identity.mfa.recovery-regenerate" || origin.query.CommandID == "" ||
		origin.query.TenantID != admitted.Binding.TenantID || origin.query.UserID != admitted.Binding.UserID ||
		config.RetentionPolicyVersion != receipt.RetentionPolicyVersion {
		t.Fatal("MFA commit failure requires the selected worker and genuine independently admitted regeneration")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	contract, selected := config.ConsumerContracts["identity/mfa"]
	if !selected {
		t.Fatal("MFA commit failure requires the configured native consumer contract")
	}
	selection := kernel.UserAnonymizeRecoveryRegenerationOutputSelection{
		Contract: contract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(origin.query.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("MFA commit failure requires a canonical original regeneration command")
	}
	before := observeReferenceNativeRecoveryRegenerationOutput(t, ctx, f.pool.Raw(), scope, origin)
	if !before.generated || before.empty || before.marked || before.exactMarker {
		t.Fatal("MFA commit failure must precede original regeneration output disposal")
	}
	admin := identity.UserID(admitted.Binding.ActorID)
	adminBefore := observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, admin)
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	assertCustody := func() {
		t.Helper()
		if observeReferenceNativeRecoveryRegenerationOutput(t, ctx, f.pool.Raw(), scope, origin) != before ||
			!reflect.DeepEqual(observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, admin), adminBefore) ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("failed MFA output commit changed original custody, unrelated material or pending admission")
		}
		assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	}

	// This trigger exists only inside this disposable integration fixture. Quote
	// its exact original with PostgreSQL format rather than interpolating IDs.
	var install string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT format($1::text,$2::text,$3::text)`, `
CREATE FUNCTION identity.reference_mfa_material_commit_failure() RETURNS trigger
LANGUAGE plpgsql AS $body$
BEGIN
 RAISE EXCEPTION USING ERRCODE='23514',CONSTRAINT='reference_mfa_material_commit_failure',
 MESSAGE='reference disposable-fixture commit failure';
END
$body$;
CREATE CONSTRAINT TRIGGER reference_mfa_material_commit_failure
 AFTER UPDATE ON identity.commands DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN (NEW.tenant_id=%L AND NEW.command_id=decode(%L,'hex')
 AND NEW.purpose='identity.mfa.recovery-regenerate'
 AND OLD.recovery_regeneration_output_erased_cascade_id IS NULL
 AND NEW.recovery_regeneration_output_erased_cascade_id IS NOT NULL)
 EXECUTE FUNCTION identity.reference_mfa_material_commit_failure();`, string(scope.TenantID), hex.EncodeToString(command)).Scan(&install); err != nil {
		t.Fatal("prepare the disposable deferred commit constraint", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, install); err != nil {
		t.Fatal("install the disposable deferred commit constraint", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := f.pool.Raw().Exec(cleanup, `
DROP TRIGGER reference_mfa_material_commit_failure ON identity.commands;
DROP FUNCTION identity.reference_mfa_material_commit_failure();`); err != nil {
			t.Error("remove the disposable deferred commit constraint", err)
		}
	}()

	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("borrow native MFA staging transaction", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	staged, err := kernel.StageUserAnonymizeRecoveryRegenerationOutputErasure(ctx, tx, scope, origin.query.CommandID, selection)
	if err != nil || staged != (kernel.UserAnonymizeRecoveryRegenerationOutputResult{Status: kernel.UserAnonymizeRecoveryRegenerationOutputStaged}) {
		t.Fatal("deferred constraint prevented native MFA staging instead of commit", err)
	}
	wantStaged := before
	wantStaged.generated, wantStaged.empty, wantStaged.marked, wantStaged.exactMarker, wantStaged.outputDigest = false, true, true, true, ""
	if observeReferenceNativeRecoveryRegenerationOutput(t, ctx, tx, scope, origin) != wantStaged {
		t.Fatal("native MFA staging did not retain history and stage the exact output disposition")
	}
	commitErr := tx.Commit(ctx)
	var constraint *pgconn.PgError
	if !errors.As(commitErr, &constraint) || constraint.Code != "23514" ||
		constraint.ConstraintName != "reference_mfa_material_commit_failure" {
		t.Fatal("native MFA commit did not reach the controlled deferred failure", commitErr)
	}
	assertCustody()

	got, err := worker.DisposeRecoveryRegenerationOutput(ctx, scope, origin.query.CommandID)
	if got != (kernel.UserAnonymizeRecoveryRegenerationOutputResult{}) || err != (identity.UnavailableError{}) {
		t.Fatal("failed public MFA commit exposed provisional progress or an unredacted dependency error")
	}
	assertCustody()
}
