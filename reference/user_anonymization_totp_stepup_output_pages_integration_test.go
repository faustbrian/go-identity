//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationTOTPStepUpOutputPages(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeTOTPProofOrigin: true, anonymizeReferenceTOTPStepUpOutputs: true,
	}, true)
}

func proveReferenceTOTPStepUpOutputPages(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	c reference.StoreConfiguration, admitted identity.CommandResult, original referenceNativeTOTPProofOrigin,
) {
	t.Helper()
	query := original.query
	if admitted.Outcome != identity.CommitOutcomeCommitted || admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold ||
		admitted.UserAnonymize.Status != identity.RevocationPending || admitted.Binding.TenantID != query.TenantID ||
		admitted.Binding.UserID != query.UserID || admitted.Binding.ActorID == query.ActorID {
		t.Fatal("step-up output paging requires a genuinely verified original and separate held admission")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: query.TenantID, UserID: query.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	owner, err := features.MFAActiveStepUp()
	if err != nil {
		t.Fatal("native step-up recovery owner is not available", err)
	}
	before := observeReferenceNativeTOTPStepUpOutput(t, ctx, f.pool.Raw(), original)
	before.requireRetained(t)
	if worker, err := features.UserAnonymizationTOTPStepUpOutputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default graph exposed step-up output paging", err)
	}

	stores, active := f.recomposeTOTPStepUpOutputs(reference.TOTPStepUpOutputCleanupConfiguration{Enable: true})
	if err := active.Initialize(ctx); err == nil {
		t.Fatal("step-up output cleanup initialized without native migration history")
	}
	worker, err := active.UserAnonymizationTOTPStepUpOutputs()
	if err != nil || worker == nil {
		t.Fatal("selected graph did not expose a graph-bound step-up worker", err)
	}
	page := mfapg.UserAnonymizeTOTPStepUpOutputPage{Limit: 1}
	if result, err := worker.Sweep(ctx, scope, page); result != (mfapg.UserAnonymizeTOTPStepUpOutputPageResult{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("uninitialized step-up worker returned progress", err)
	}
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres"})
	want := map[string]bool{"1_identity_totp_stepup_output_disposition": true, "2_identity_totp_stepup_output_disposition_validate": true}
	if len(request.Plan.Steps) != len(want) {
		t.Fatal("step-up rollout selected unrelated or incomplete migration steps")
	}
	for _, step := range request.Plan.Steps {
		if !want[step.ID] || step.Owner != "identity/postgres" {
			t.Fatal("step-up rollout selected an unexpected native phase", step.ID)
		}
		delete(want, step.ID)
	}
	request.CommandID = "migration_totp_stepup_output_pages_01"
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("totp-stepup-output-pages-managed-rollout"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply both native step-up output migration phases", err)
	}
	if err := active.Initialize(ctx); err != nil {
		t.Fatal("selected step-up output worker could not initialize after rollout", err)
	}
	// Verify each startup profile before the signed-proof fixture installs
	// its separate test-only MFA history.
	for _, installed := range []bool{false, true} {
		_, retained := f.recomposeTOTPStepUpOutputs(reference.TOTPStepUpOutputCleanupConfiguration{UseInstalledHistory: installed})
		if err := retained.Initialize(ctx); err != nil {
			t.Fatalf("disabled step-up dispatch failed to verify history (external=%t): %v", installed, err)
		}
		if worker, err := retained.UserAnonymizationTOTPStepUpOutputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatalf("retained step-up history exposed dispatch (external=%t)", installed)
		}
	}
	if result, err := worker.Sweep(ctx, scope, page); err != nil || result != (mfapg.UserAnonymizeTOTPStepUpOutputPageResult{Held: true}) {
		t.Fatal("held step-up page exposed progress", err)
	}
	observeReferenceNativeTOTPStepUpOutput(t, ctx, f.pool.Raw(), original).requireUnchanged(t, before)

	// Erase the signed proof first using its independent native authority.
	// The output worker must find the original from retained non-secret lineage.
	original.proveDisposal(t, ctx, f, features, c, admitted)
	observeReferenceNativeTOTPStepUpOutput(t, ctx, f.pool.Raw(), original).requireUnchanged(t, before)
	wantPage := mfapg.UserAnonymizeTOTPStepUpOutputPageResult{Examined: 1, Staged: 1, NextProofID: string(query.CommandID)}
	for range 2 {
		result, err := worker.Sweep(ctx, scope, page)
		if err != nil || result != wantPage {
			t.Fatal("step-up sweep lost exact original progress or replay stability", err)
		}
		observeReferenceNativeTOTPStepUpOutput(t, ctx, f.pool.Raw(), original).requireCleared(t, before)
		original.requireOutcome(t, ctx, owner)
		assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	}
	if result, err := worker.Sweep(ctx, scope, mfapg.UserAnonymizeTOTPStepUpOutputPage{AfterProofID: wantPage.NextProofID, Limit: 1}); err != nil ||
		result != (mfapg.UserAnonymizeTOTPStepUpOutputPageResult{}) {
		t.Fatal("exhausted step-up traversal returned further work", err)
	}
}
