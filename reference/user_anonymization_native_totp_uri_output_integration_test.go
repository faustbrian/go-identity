//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationNativeTOTPURIOutputErasure(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeTOTPURIOutput: true,
	}, true)
}

func proveReferenceNativeTOTPURIOutputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	config reference.StoreConfiguration, admitted identity.CommandResult, enrollment referenceNativeEnrollmentRecoveryOrigin,
) {
	t.Helper()
	if admitted.Outcome != identity.CommitOutcomeCommitted || admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold ||
		admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) || enrollment.query.UserID != admitted.Binding.UserID {
		t.Fatal("URI disposal requires the genuine held target and independent administrator")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_totp_uri_output_disposition")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeTOTPURIOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install disposition after the genuine provisioning reveals", err)
	}
	admin := identity.UserID(admitted.Binding.ActorID)
	target := observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, scope.UserID)
	adminBefore := observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, admin)
	if !target.output || target.marked || !adminBefore.output || adminBefore.marked || target.original == adminBefore.original ||
		target.original == enrollment.query.CommandID || target.factor != enrollment.query.RecordID {
		t.Fatal("native provisioning outputs must be distinct from each other and the original enrollment")
	}
	owner, err := features.MFAProvisioningURI()
	if err != nil {
		t.Fatal(err)
	}
	recovery := enrollment.query
	recovery.OperationID, recovery.CommandID = "identity.mfa.totp-uri", target.original
	caller := enrollment.caller.Clone()
	caller.Request.Action = "identity.mfa.totp-uri"
	assertReceipt := func() {
		t.Helper()
		result, err := owner.RecoverTotpUri(ctx, recovery, caller)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.URI.URI != "" {
			t.Fatal("provisioning recovery lost the original receipt or returned URI material", err)
		}
	}
	stage := func(tx pgx.Tx, original identity.CommandID, want kernel.UserAnonymizeTOTPURIOutputStatus) {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := kernel.StageUserAnonymizeTOTPURIOutputErasure(call, tx, scope, original, kernel.UserAnonymizeTOTPURIOutputSelection{
			Contract: config.UserAnonymization.ConsumerContracts["identity/mfa"], RetentionPolicyVersion: config.UserAnonymization.RetentionPolicyVersion,
		})
		if err != nil || result.Status != want {
			t.Fatalf("native URI disposition returned status %d, want %d: %v", result.Status, want, err)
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
	assertReceipt()
	tx := begin()
	stage(tx, target.original, kernel.UserAnonymizeTOTPURIOutputHeld)
	if err := tx.Commit(ctx); err != nil || observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, scope.UserID) != target {
		t.Fatal("the hold did not preserve original URI output", err)
	}
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release the lawful hold", err)
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	disposed := target
	disposed.output, disposed.marked = false, true
	for _, commit := range []bool{false, true, true} {
		tx = begin()
		stage(tx, adminBefore.original, kernel.UserAnonymizeTOTPURIOutputAbsent)
		stage(tx, enrollment.query.CommandID, kernel.UserAnonymizeTOTPURIOutputAbsent)
		stage(tx, target.original, kernel.UserAnonymizeTOTPURIOutputStaged)
		if observeReferenceTOTPURIOutput(t, ctx, tx, scope, scope.UserID) != disposed || observeReferenceTOTPURIOutput(t, ctx, tx, scope, admin) != adminBefore {
			t.Fatal("URI disposal changed original or unrelated custody outside generated output")
		}
		assertReferenceNativeTOTPPending(t, ctx, tx, scope)
		want := target
		if commit {
			err = tx.Commit(ctx)
			want = disposed
		} else {
			err = tx.Rollback(ctx)
		}
		if err != nil || observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, scope.UserID) != want ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("URI disposal changed committed custody, admission or retry state", err)
		}
		assertReceipt()
	}
}

type referenceTOTPURIOutputSnapshot struct {
	original       identity.CommandID
	factor, digest string
	output, marked bool
}

func observeReferenceTOTPURIOutput(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, scope kernel.UserAnonymizeCascadeScope, user identity.UserID) referenceTOTPURIOutputSnapshot {
	t.Helper()
	var key []byte
	var out referenceTOTPURIOutputSnapshot
	err := q.QueryRow(ctx, `SELECT c.command_id,f.factor_id,c.preparation_ciphertext IS NOT NULL,
 COALESCE(c.totp_uri_output_erased_cascade_id=$3 AND c.totp_uri_output_erased_generation::text=$4,false),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(c)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation',
 'totp_uri_output_erased_cascade_id','totp_uri_output_erased_generation'],to_jsonb(f),to_jsonb(k))::text,'UTF8')),'hex')
 FROM identity_mfa.totp_factors f
 JOIN identity.commands c ON (c.tenant_id,c.purpose,c.command_id)=(f.tenant_id,f.reveal_purpose,f.reveal_command_id)
 JOIN identity.identity_command_id_claims k ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.reveal_consumed AND f.reveal_purpose='identity.mfa.totp-uri'`,
		string(scope.TenantID), string(user), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&key, &out.factor, &out.output, &out.marked, &out.digest)
	if err != nil || len(key) != 16 || len(out.digest) != 64 {
		t.Fatal("observe the exact native provisioning output and retained original custody", err)
	}
	out.original = identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
	return out
}

func TestReferencePostgresUserAnonymizationTOTPProvisioningOutputPages(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeTOTPURIOutput: true, anonymizeReferenceTOTPURIOutputs: true,
	}, true)
}

func proveReferenceTOTPProvisioningOutputPages(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	c reference.StoreConfiguration, admitted identity.CommandResult, enrollment referenceNativeEnrollmentRecoveryOrigin,
) {
	t.Helper()
	if admitted.Outcome != identity.CommitOutcomeCommitted || admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold ||
		admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) || enrollment.query.UserID != admitted.Binding.UserID ||
		f.recomposeTOTPProvisioningOutputs == nil {
		t.Fatal("URI output pages require the real held subject, independent administrator and selected graph composition")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	if worker, err := features.UserAnonymizationTOTPProvisioningOutputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default graph exposed a provisioning output worker")
	}
	retainedStores, retained := f.recomposeTOTPProvisioningOutputs(reference.TOTPProvisioningOutputCleanupConfiguration{}, false)
	if worker, err := retained.UserAnonymizationTOTPProvisioningOutputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retained provisioning output history exposed dispatch")
	}
	activeStores, active := f.recomposeTOTPProvisioningOutputs(reference.TOTPProvisioningOutputCleanupConfiguration{Enable: true}, false)
	if err := active.Initialize(ctx); err == nil {
		t.Fatal("provisioning output cleanup initialized before selected native history")
	}
	worker, err := active.UserAnonymizationTOTPProvisioningOutputs()
	if err != nil || worker == nil {
		t.Fatal("explicit URI output selection did not expose a graph-bound worker", err)
	}
	page := mfapg.UserAnonymizeTOTPURIOutputPage{Limit: 1}
	if result, err := worker.Sweep(ctx, scope, page); result != (mfapg.UserAnonymizeTOTPURIOutputPageResult{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("cold provisioning output graph returned progress before migration readiness", result, err)
	}
	modules := []reference.ModuleID{"identity/postgres"}
	request := applyRequest(t, ctx, activeStores, modules)
	wantSteps := map[string]bool{"1_identity_totp_uri_output_disposition": true, "2_identity_totp_uri_output_disposition_validate": true}
	if len(request.Plan.Steps) != len(wantSteps) {
		t.Fatal("provisioning output rollout selected unrelated or incomplete migration work")
	}
	for _, step := range request.Plan.Steps {
		if !wantSteps[step.ID] || step.Owner != "identity/postgres" {
			t.Fatal("provisioning output rollout selected the wrong native phase", step.ID)
		}
		delete(wantSteps, step.ID)
	}
	retainedPlan, err := retainedStores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if err != nil || !reflect.DeepEqual(retainedPlan.Plan, request.Plan) {
		t.Fatal("disabling provisioning output dispatch changed selected native history", err)
	}
	request.CommandID = "migration_totp_provisioning_output_01"
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("totp-provisioning-output-managed-rollout"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := activeStores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply provisioning output expansion and validation through the Reference migration authority", err)
	}
	if err := retained.Initialize(ctx); err != nil {
		t.Fatal("retained provisioning output history did not initialize after rollout", err)
	}
	if worker, err := retained.UserAnonymizationTOTPProvisioningOutputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("initialized retained provisioning output history activated dispatch")
	}
	if err := active.Initialize(ctx); err != nil {
		t.Fatal("provisioning output cleanup did not initialize after native rollout", err)
	}
	if plan, err := activeStores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules}); err != nil || len(plan.Plan.Steps) != 0 {
		t.Fatal("initialized provisioning output cleanup planned additional migration work", err)
	}
	worker, err = active.UserAnonymizationTOTPProvisioningOutputs()
	if err != nil || worker == nil {
		t.Fatal("initialized provisioning output graph lost its worker", err)
	}
	admin := identity.UserID(admitted.Binding.ActorID)
	target := observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, scope.UserID)
	adminBefore := observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, admin)
	if !target.output || target.marked || !adminBefore.output || adminBefore.marked || target.original == adminBefore.original ||
		target.original == enrollment.query.CommandID || target.factor != enrollment.query.RecordID {
		t.Fatal("URI page origin must be a genuine reveal, distinct from enrollment and the administrator's reveal")
	}
	owner, err := features.MFAProvisioningURI()
	if err != nil {
		t.Fatal(err)
	}
	recovery := enrollment.query
	recovery.OperationID, recovery.CommandID = "identity.mfa.totp-uri", target.original
	caller := enrollment.caller.Clone()
	caller.Request.Action = "identity.mfa.totp-uri"
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertCustody := func(held bool, want referenceTOTPURIOutputSnapshot) {
		t.Helper()
		result, err := owner.RecoverTotpUri(ctx, recovery, caller)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.URI.URI != "" {
			t.Fatal("URI page cleanup lost original commitment or disclosed provisioning credentials through recovery", err)
		}
		if observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, scope.UserID) != want ||
			observeReferenceTOTPURIOutput(t, ctx, f.pool.Raw(), scope, admin) != adminBefore ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, held) != pending {
			t.Fatal("URI page cleanup changed retained original custody, unrelated administrator output or pending admission")
		}
		assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	}
	assertCustody(true, target)
	for range 2 {
		result, err := worker.Sweep(ctx, scope, page)
		if err != nil || result != (mfapg.UserAnonymizeTOTPURIOutputPageResult{Held: true}) {
			t.Fatal("held URI page exposed a factor cursor, counts or provisional progress", result, err)
		}
		assertCustody(true, target)
	}
	// This disposable fixture has independent hold authority; the worker does not.
	if tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the genuinely admitted disposable subject's hold", err)
	}
	pending.holdVersion++
	assertCustody(false, target)
	disposed := target
	disposed.output, disposed.marked = false, true
	wantPage := mfapg.UserAnonymizeTOTPURIOutputPageResult{Examined: 1, Staged: 1, NextFactorID: target.factor}
	for range 2 {
		// Empty-start retry uses no original command identity. Exact native
		// disposal markers reconcile a commit whose acknowledgement was lost.
		result, err := worker.Sweep(ctx, scope, page)
		if err != nil || result != wantPage {
			t.Fatal("URI page did not return exact committed retained-factor progress", result, err)
		}
		assertCustody(false, disposed)
	}
	if result, err := worker.Sweep(ctx, scope, mfapg.UserAnonymizeTOTPURIOutputPage{AfterFactorID: target.factor, Limit: 1}); err != nil || result != (mfapg.UserAnonymizeTOTPURIOutputPageResult{}) {
		t.Fatal("exhausted URI traversal returned a cursor or invented further work", result, err)
	}
	assertCustody(false, disposed)
	if c.MFAOTPEnrollment != nil || c.UserAnonymization.EnableMFAMaterialCleanup || c.UserAnonymization.RetainMFAMaterialCleanupHistory {
		t.Fatal("TOTP provisioning cleanup witness unexpectedly depended on OTP or the mixed material worker")
	}
	assertReferenceTOTPProvisioningRolloutOrder(t, ctx, f)
}

func assertReferenceTOTPProvisioningRolloutOrder(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	selection := reference.TOTPProvisioningOutputCleanupConfiguration{Enable: true}
	lateStores, _ := f.recomposeTOTPProvisioningOutputs(selection, true)
	request := applyRequest(t, ctx, lateStores, []reference.ModuleID{"identity/postgres"})
	request.CommandID = "migration_totp_provisioning_order_01"
	var err error
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("totp-provisioning-output-reject-late-signup"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := lateStores.ReferenceMigrationApply(ctx, request)
	if err == nil || result.Result.State() != reference.MigrationApplyIncompatible {
		t.Fatal("Reference applied a legacy guard replacement after URI history", err)
	}
	var signupMarker bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
 WHERE attrelid='identity.commands'::regclass AND attname='signup_output_erased_cascade_id' AND NOT attisdropped)`).Scan(&signupMarker); err != nil || signupMarker {
		t.Fatal("rejected rollout changed native command storage", err)
	}
	_, intact := f.recomposeTOTPProvisioningOutputs(selection, false)
	if err := intact.Initialize(ctx); err != nil {
		t.Fatal("rejected rollout changed the installed URI predicate", err)
	}

	// An older external native runner can still replace the predicate directly.
	// A fresh Reference graph must detect that installed drift.
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace("identity_test_legacy_signup_output")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.UserAnonymizeSignupOutputMigrationSource{Version: 1, ValidationVersion: 2}, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the real legacy optional history through its native runner", err)
	}
	_, drift := f.recomposeTOTPProvisioningOutputs(selection, false)
	if err := drift.Initialize(ctx); err == nil {
		t.Fatal("Reference accepted an externally replaced URI preparation predicate")
	}
}
