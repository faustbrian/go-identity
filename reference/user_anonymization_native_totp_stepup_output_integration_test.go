//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationNativeTOTPStepUpOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeTOTPProofOrigin: true, anonymizeNativeTOTPStepUpOutput: true,
	}, true)
}

func proveReferenceNativeTOTPStepUpOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	c reference.StoreConfiguration, admitted identity.CommandResult, original referenceNativeTOTPProofOrigin,
) {
	t.Helper()
	query := original.query
	if admitted.Outcome != identity.CommitOutcomeCommitted || admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold ||
		admitted.UserAnonymize.Status != identity.RevocationPending || admitted.Binding.TenantID != query.TenantID ||
		admitted.Binding.UserID != query.UserID || admitted.Binding.ActorID == query.ActorID {
		t.Fatal("step-up preparation disposal requires the genuine independently admitted held target")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: query.TenantID, UserID: query.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	owner, err := features.MFAActiveStepUp()
	if err != nil {
		t.Fatal("native step-up recovery owner is not available", err)
	}
	before := observeReferenceNativeTOTPStepUpOutput(t, ctx, f.pool.Raw(), original)
	before.requireRetained(t)
	original.requireSignedMaterial(t, ctx, f)
	original.requireOutcome(t, ctx, owner)

	stage := func(tx pgx.Tx, want kernel.UserAnonymizeTOTPStepUpOutputStatus) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := kernel.StageUserAnonymizeTOTPStepUpOutputErasure(call, tx, scope, query.CommandID, kernel.UserAnonymizeTOTPStepUpOutputSelection{
			Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion,
		})
		if err != nil || result.Status != want {
			t.Fatalf("native step-up disposition status %d, want %d: %v", result.Status, want, err)
		}
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin borrowed genuine step-up disposition", err)
		}
		t.Cleanup(func() {
			clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer cancel()
			_ = tx.Rollback(clean)
		})
		return tx
	}
	tx := begin()
	stage(tx, kernel.UserAnonymizeTOTPStepUpOutputHeld)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit a held no-op without disposition history", err)
	}
	observeReferenceNativeTOTPStepUpOutput(t, ctx, f.pool.Raw(), original).requireUnchanged(t, before)

	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_totp_stepup_output_disposition")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeTOTPStepUpOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install step-up disposition after genuine production of the original", err)
	}
	assertReferenceLateSignupOutputComposesWithStepUp(t, ctx, f)
	observeReferenceNativeTOTPStepUpOutput(t, ctx, f.pool.Raw(), original).requireUnchanged(t, before)
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release the isolated original's held admission", err)
	}
	tx = begin()
	stage(tx, kernel.UserAnonymizeTOTPStepUpOutputStaged)
	observeReferenceNativeTOTPStepUpOutput(t, ctx, tx, original).requireCleared(t, before)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal("roll back the borrowed erasure", err)
	}
	observeReferenceNativeTOTPStepUpOutput(t, ctx, f.pool.Raw(), original).requireUnchanged(t, before)
	for range 2 {
		tx = begin()
		stage(tx, kernel.UserAnonymizeTOTPStepUpOutputStaged)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit exact native step-up disposition or its retry", err)
		}
		observeReferenceNativeTOTPStepUpOutput(t, ctx, f.pool.Raw(), original).requireCleared(t, before)
		original.requireOutcome(t, ctx, owner)
	}

	// Native proof-record erasure is a different consumer effect. This worker
	// preserves that record, and exposes no proof through command recovery.
	original.requireSignedMaterial(t, ctx, f)
	assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
}

// The signup output disposition installs a composing step: it appends its own
// exemption to the command preparation guard instead of replacing the whole
// predicate. Selected after native step-up history, it must therefore apply,
// and the step-up exemption must survive it; the erasures this test commits
// afterwards are refused by the guard if that exemption were gone. A genuine
// legacy replacement is still detected (assertReferenceTOTPProvisioningRolloutOrder).
func assertReferenceLateSignupOutputComposesWithStepUp(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	if f.recomposeLegacySignupOutputMigration == nil {
		t.Fatal("the late signup-output migration fixture is missing")
	}
	late := f.recomposeLegacySignupOutputMigration()
	request := applyRequest(t, ctx, late, []reference.ModuleID{"identity/postgres"})
	request.CommandID = "migration_totp_stepup_order_01"
	key, err := identity.NewIdempotencyKey([]byte("totp-stepup-output-compose-late-signup"))
	if err != nil {
		t.Fatal(err)
	}
	request.IdempotencyKey = key
	result, err := late.ReferenceMigrationApply(ctx, request)
	if err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatalf("Reference did not apply the composing late signup output: state=%d err=%v", result.Result.State(), err)
	}
	var signupMarker bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
 WHERE attrelid='identity.commands'::regclass AND attname='signup_output_erased_cascade_id' AND NOT attisdropped)`).Scan(&signupMarker); err != nil || !signupMarker {
		t.Fatal("the late signup output did not install its command storage", err)
	}
}
