//go:build integration

package reference_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestReferencePostgresUserAnonymizationMFAOTPInputPages(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeMFAOTPInput: true, anonymizeMFAOTPInputPages: true,
	}, true)
}

func proveReferenceMFAOTPInputPages(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	admitted identity.CommandResult, original referenceNativeMFAOTPInputOrigin,
) {
	t.Helper()
	if admitted.Outcome != identity.CommitOutcomeCommitted || admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold ||
		admitted.Binding.UserID != original.user || admitted.Binding.ActorID == identity.ActorID(original.user) {
		t.Fatal("this witness requires independently admitted, held, genuine OTP input custody")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	before := observeReferenceNativeMFAOTPInput(t, ctx, f.pool.Raw(), original)
	if !before.wrapped || before.declarationIsFinalPlan || before.cascadeMarked || before.generationMarked {
		t.Fatal("genuine committed OTP completion did not retain its original wrapper")
	}
	if worker, err := features.UserAnonymizationMFAOTPInputs(); worker != nil || err == nil {
		t.Fatal("default graph exposed a new OTP input worker")
	}
	stores, active := f.recomposeMFAOTPInputCleanup(reference.MFAOTPInputCleanupConfiguration{Enable: true})
	if err := active.Initialize(ctx); err == nil {
		t.Fatal("selected OTP input worker initialized before native history")
	}
	modules := []reference.ModuleID{"identity/postgres", "identity/session/postgres"}
	request := applyRequest(t, ctx, stores, modules)
	request.CommandID = "migration_mfa_otp_input_disposition_01"
	key, err := identity.NewIdempotencyKey([]byte("reference-mfa-otp-input-managed-rollout"))
	if err != nil {
		t.Fatal(err)
	}
	request.IdempotencyKey = key
	if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the native OTP input history through Reference migration authority", err)
	}
	if err := active.Initialize(ctx); err == nil {
		t.Fatal("selected OTP input worker initialized without the physical issuance index")
	}
	installReferencePasswordAnonymizationOriginIndex(t, ctx, active, f.pool,
		stores.UserAnonymizationMFAOTPInputIndexMigrationSource, reference.UserAnonymizationSessionCacheMigrationNamespace)
	if err := active.Initialize(ctx); err != nil {
		t.Fatal("initialize OTP input cleanup after its shared native index", err)
	}
	worker, err := active.UserAnonymizationMFAOTPInputs()
	if err != nil || worker == nil {
		t.Fatal("selected initialized graph did not expose the OTP input worker", err)
	}
	page := sessionpg.UserAnonymizeMFAOTPInputPage{Limit: 1}
	held, err := worker.Sweep(ctx, scope, page)
	if err != nil || held != (sessionpg.UserAnonymizeMFAOTPInputPageResult{Held: true}) ||
		observeReferenceNativeMFAOTPInput(t, ctx, f.pool.Raw(), original) != before {
		t.Fatal("held OTP input page read or changed the original", err)
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release the held OTP input page fixture", err)
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	sweep := func() {
		t.Helper()
		page := sessionpg.UserAnonymizeMFAOTPInputPage{Limit: 1}
		var examined, staged uint16
		for i := 0; i < 10; i++ {
			result, err := worker.Sweep(ctx, scope, page)
			if err != nil || result.Held || result.Examined != 1 || result.Staged > result.Examined {
				t.Fatal("walk the bounded native receipt prefix", err)
			}
			examined += result.Examined
			staged += result.Staged
			if !result.More {
				if result.NextSessionID != "" || examined < 2 || staged != 1 {
					t.Fatal("the walk did not isolate one OTP original among retained non-OTP receipts")
				}
				return
			}
			if result.NextSessionID <= page.AfterSessionID {
				t.Fatal("continuation did not advance after commit")
			}
			page.AfterSessionID = result.NextSessionID
		}
		t.Fatal("isolated subject receipt walk did not terminate within the fixture bound")
	}
	disposed := before
	disposed.wrapped, disposed.declarationIsFinalPlan = false, true
	disposed.cascadeMarked, disposed.generationMarked = true, true
	for range 2 {
		sweep()
		if observeReferenceNativeMFAOTPInput(t, ctx, f.pool.Raw(), original) != disposed ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("receipt discovery changed unrelated custody or acknowledged the original admission")
		}
		assertReferenceNativeMFAOTPInputRecovery(t, ctx, features, original)
	}
	for _, useInstalled := range []bool{false, true} {
		retainedStores, retained := f.recomposeMFAOTPInputCleanup(reference.MFAOTPInputCleanupConfiguration{UseInstalledHistory: useInstalled})
		if err := retained.Initialize(ctx); err != nil {
			t.Fatal("disabled dispatch could not verify the retained native storage", err)
		}
		if source, err := retainedStores.UserAnonymizationMFAOTPInputIndexMigrationSource(); useInstalled && (source != nil || err == nil) {
			t.Fatal("installed history exposed a managed migration source")
		}
		if worker, err := retained.UserAnonymizationMFAOTPInputs(); worker != nil || err == nil {
			t.Fatal("retained graph activated OTP input cleanup")
		}
	}
}
