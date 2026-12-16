//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"strconv"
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

func TestReferencePostgresUserAnonymizationNativeMFAOTPInputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeMFAOTPInput: true,
	}, true)
}

func proveReferenceNativeMFAOTPInputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	c reference.StoreConfiguration, admitted identity.CommandResult, original referenceNativeMFAOTPInputOrigin,
) {
	t.Helper()
	if witness, ok := ctx.Value(referenceMFAOTPNonissuedContextKey{}).(*referenceMFAOTPNonissuedFixture); ok {
		witness.prove(t, ctx, f, features, c, admitted)
		return
	}
	if witness, ok := ctx.Value(referenceMFAOTPOriginConsumerContextKey{}).(*referenceMFAOTPOriginConsumerWitness); ok {
		witness.prove(t, ctx, f, features, c, admitted, original)
		return
	}
	if admitted.Outcome != identity.CommitOutcomeCommitted || admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold ||
		admitted.Binding.UserID != original.user || admitted.Binding.ActorID == identity.ActorID(original.user) || original.query.CommandID == "" {
		t.Fatal("OTP input erasure requires the original completion and independent held admission")
	}
	if witness, ok := ctx.Value(referenceMFADirectOriginAttributionContextKey{}).(*referenceMFADirectOriginAttributionFixture); ok {
		witness.proveCommitted(t, ctx, f, features, original)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	commandKey, err := base64.RawURLEncoding.Strict().DecodeString(string(original.query.CommandID))
	if err != nil || len(commandKey) != 16 {
		t.Fatal("original OTP command does not have the canonical native key")
	}
	selection := kernel.UserAnonymizeMFAOTPInputSelection{Contract: c.UserAnonymization.ConsumerContracts["identity/mfa"],
		RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion}
	before := observeReferenceNativeMFAOTPInput(t, ctx, f.pool.Raw(), original)
	if !before.wrapped || before.declarationIsFinalPlan || before.cascadeMarked || before.generationMarked {
		t.Fatal("the genuine committed OTP original did not retain its encrypted input and final plan")
	}
	assertReferenceNativeMFAOTPInputRecovery(t, ctx, features, original)
	installReferenceMFAOTPInputDisposition(t, ctx, f)

	apply := func(tx pgx.Tx, want kernel.UserAnonymizeMFAOTPInputStatus) {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := kernel.StageUserAnonymizeMFAOTPInputErasure(bounded, tx, scope, original.query.CommandID, selection)
		if err != nil || result.Status != want {
			t.Fatalf("native OTP input disposition status %d, want %d: %v", result.Status, want, err)
		}
	}
	begin := func() pgx.Tx {
		t.Helper()
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	tx := begin()
	apply(tx, kernel.UserAnonymizeMFAOTPInputHeld)
	if err := tx.Commit(ctx); err != nil || observeReferenceNativeMFAOTPInput(t, ctx, f.pool.Raw(), original) != before {
		t.Fatal("held OTP input did not preserve the original", err)
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release the held OTP input fixture", err)
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	disposed := before
	disposed.wrapped, disposed.declarationIsFinalPlan = false, true
	disposed.cascadeMarked, disposed.generationMarked = true, true
	for _, commit := range []bool{false, true, true} {
		tx = begin()
		apply(tx, kernel.UserAnonymizeMFAOTPInputStaged)
		if observeReferenceNativeMFAOTPInput(t, ctx, tx, original) != disposed {
			t.Fatal("OTP disposition changed original journal, claim, continuation or issued-session custody")
		}
		var exactMarker bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM identity.commands
 WHERE tenant_id=$1 AND purpose='identity.mfa.otp-verify' AND command_id=$2
  AND mfa_otp_input_erased_cascade_id=$3 AND mfa_otp_input_erased_generation=$4::text::numeric)`,
			string(scope.TenantID), commandKey, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		).Scan(&exactMarker); err != nil || !exactMarker {
			t.Fatal("OTP input marker lost its exact original cascade and generation", err)
		}
		want := before
		var err error
		if commit {
			err = tx.Commit(ctx)
			want = disposed
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil || observeReferenceNativeMFAOTPInput(t, ctx, f.pool.Raw(), original) != want ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("OTP input disposition changed retained admission or rollback/retry state", err)
		}
		assertReferenceNativeMFAOTPInputRecovery(t, ctx, features, original)
		assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	}
}

func installReferenceMFAOTPInputDisposition(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_mfa_otp_input_disposition")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeMFAOTPInputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the exact native expansion and validation after the genuine OTP original", err)
	}
}

func installReferenceMFADirectOriginAttributionSchema(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_mfa_direct_origin_attribution")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeMFADirectOriginAttributionMigrationSource{
		Version: 1, ValidationVersion: 2, IndexVersion: 3,
	}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the hold-safe subject-history schema before preparing the OTP original", err)
	}
}
