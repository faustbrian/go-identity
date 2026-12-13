//go:build integration

package reference_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func selectReferenceMFAMaterialCleanup(selected *reference.UserAnonymizationConfiguration, retain bool) {
	selected.EnableMFAMaterialCleanup = !retain
	selected.RetainMFAMaterialCleanupHistory = retain
}

func proveReferenceMFAMaterialCleanupRollout(t *testing.T, ctx context.Context, f liveStores,
	legacy reference.FeatureSet, recompose func(retain bool) (reference.StoreSet, reference.FeatureSet),
) (*reference.UserAnonymizationMFAMaterialWorker, reference.FeatureSet, func()) {
	t.Helper()
	if worker, err := legacy.UserAnonymizationMFAMaterial(); !errors.As(err, new(identity.UnavailableError)) || worker != nil {
		t.Fatal("legacy graph exposed MFA material cleanup without explicit selection")
	}
	predecessor := readReferenceMFAMaterialRolloutLedgers(t, ctx, f, "", "identity_mfa")
	if len(predecessor[0]) == 0 || len(predecessor[1]) == 0 {
		t.Fatal("MFA material rollout requires installed original kernel and MFA histories")
	}
	before := observeReferenceMFAMaterialRollout(t, ctx, f)
	if before.factorUsers < 2 || before.factors < 2 || before.codes == 0 || before.commands == 0 {
		t.Fatal("MFA material rollout requires genuine target and administrator enrollment history")
	}
	stores, active := recompose(false)
	if err := active.Initialize(ctx); err == nil {
		t.Fatal("selected MFA material cleanup initialized before required native rollout")
	}
	worker, err := active.UserAnonymizationMFAMaterial()
	if err != nil {
		t.Fatal("explicitly selected MFA material worker unavailable", err)
	}
	cold, err := worker.SweepTOTPFactors(ctx, kernel.UserAnonymizeCascadeScope{TenantID: otpTenant}, mfapg.UserAnonymizeTOTPFactorPage{Limit: 1})
	if !errors.As(err, new(identity.UnavailableError)) || cold != (mfapg.UserAnonymizeTOTPFactorPageResult{}) {
		t.Fatal("cold selected graph dispatched MFA cleanup before required schema", err)
	}
	modules := []reference.ModuleID{"identity/mfa/postgres", "identity/postgres"}
	request := applyRequest(t, ctx, stores, modules)
	assertReferenceMFAMaterialRolloutPlan(t, request.Plan)
	retainedStores, retainedCold := recompose(true)
	if worker, err := retainedCold.UserAnonymizationMFAMaterial(); !errors.As(err, new(identity.UnavailableError)) || worker != nil {
		t.Fatal("retaining cleanup history exposed the disabled MFA worker")
	}
	retainedPlan, err := retainedStores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if err != nil || !reflect.DeepEqual(retainedPlan.Plan, request.Plan) {
		t.Fatal("disabling MFA dispatch changed the selected native rollout history", err)
	}
	if err := retainedStores.Close(ctx); err != nil {
		t.Fatal("close the unused retained-history composition", err)
	}
	assertOriginal := func() {
		t.Helper()
		installed := readReferenceMFAMaterialRolloutLedgers(t, ctx, f, "", "identity_mfa")
		if !slices.Equal(installed[0], predecessor[0]) || !slices.Equal(installed[1], predecessor[1]) {
			t.Fatal("MFA material rollout changed an original kernel or MFA migration record")
		}
		if observeReferenceMFAMaterialRollout(t, ctx, f) != before {
			t.Fatal("MFA material rollout changed populated command, factor, proof or recovery custody")
		}
	}
	assertOriginal()
	request.CommandID = "migration_mfa_material_disposition_01"
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("mfa-material-populated-rollout-original"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply separately committed native MFA expansions and output validation phases", err)
	}
	assertOriginal()
	installed := readReferenceMFAMaterialRolloutLedgers(t, ctx, f, "identity_mfa_material_disposition", "identity_mfa_output_disposition")
	if len(installed[0]) != 3 || len(installed[1]) != 6 {
		t.Fatal("native rollout omitted a material expansion or a distinct output validation record")
	}
	var validated int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.commands'::pg_catalog.regclass AND convalidated
 AND conname IN ('identity_totp_enrollment_output_disposition_shape',
 'identity_otp_enrollment_output_disposition_shape','identity_recovery_regeneration_output_disposition_shape')`).Scan(&validated); err != nil || validated != 3 {
		t.Fatal("selected output validation phases did not commit on populated command history", err)
	}
	if err := active.Initialize(ctx); err != nil {
		t.Fatal("selected MFA material cleanup failed to initialize after native rollout", err)
	}
	worker, err = active.UserAnonymizationMFAMaterial()
	if err != nil || worker == nil {
		t.Fatal("initialized MFA material graph did not expose its selected worker", err)
	}
	assertOriginal()
	finish := func() {
		t.Helper()
		afterErasure := observeReferenceMFAMaterialRollout(t, ctx, f)
		if err := stores.Close(ctx); err != nil {
			t.Fatal("stop selected MFA material graph before retained-history restart", err)
		}
		restartedStores, restarted := recompose(true)
		if err := restarted.Initialize(ctx); err != nil {
			t.Fatal("retained-history MFA graph failed to restart against the same populated storage", err)
		}
		if worker, err := restarted.UserAnonymizationMFAMaterial(); !errors.As(err, new(identity.UnavailableError)) || worker != nil {
			t.Fatal("disabled graph dispatched MFA material cleanup after retained-history restart")
		}
		plan, err := restartedStores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
		if err != nil || len(plan.Plan.Steps) != 0 {
			t.Fatal("retained-history restart introduced new native migration work", err)
		}
		retained := readReferenceMFAMaterialRolloutLedgers(t, ctx, f, "identity_mfa_material_disposition", "identity_mfa_output_disposition")
		if !slices.Equal(retained[0], installed[0]) || !slices.Equal(retained[1], installed[1]) ||
			observeReferenceMFAMaterialRollout(t, ctx, f) != afterErasure {
			t.Fatal("retained-history restart changed installed rollout records or populated custody")
		}
		original := readReferenceMFAMaterialRolloutLedgers(t, ctx, f, "", "identity_mfa")
		if !slices.Equal(original[0], predecessor[0]) || !slices.Equal(original[1], predecessor[1]) {
			t.Fatal("retained-history restart changed an original kernel or MFA migration record")
		}
	}
	return worker, active, finish
}

func assertReferenceMFAMaterialRolloutPlan(t *testing.T, plan reference.MigrationPlan) {
	t.Helper()
	want := map[string]reference.ModuleID{
		"identity_mfa_totp_verification_erasure":                     "identity/mfa/postgres",
		"identity_mfa_otp_verification_erasure":                      "identity/mfa/postgres",
		"identity_mfa_recovery_code_erasure":                         "identity/mfa/postgres",
		"identity_totp_enrollment_output_disposition":                "identity/postgres",
		"identity_totp_enrollment_output_disposition_validate":       "identity/postgres",
		"identity_otp_enrollment_output_disposition":                 "identity/postgres",
		"identity_otp_enrollment_output_disposition_validate":        "identity/postgres",
		"identity_recovery_regeneration_output_disposition":          "identity/postgres",
		"identity_recovery_regeneration_output_disposition_validate": "identity/postgres",
	}
	if len(plan.Steps) != len(want) {
		t.Fatal("MFA material selection did not isolate its nine native rollout phases")
	}
	for _, step := range plan.Steps {
		_, name, ok := strings.Cut(step.ID, "_")
		owner, exists := want[name]
		if !ok || !exists || step.Owner != owner {
			t.Fatal("MFA material rollout planned an unexpected native operation or owner")
		}
		delete(want, name)
	}
	if len(want) != 0 {
		t.Fatal("MFA material rollout duplicated a native operation and omitted another")
	}
}

func readReferenceMFAMaterialRolloutLedgers(t *testing.T, ctx context.Context, f liveStores, namespaces ...string) [][]migrations.Record {
	t.Helper()
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	result := make([][]migrations.Record, 0, len(namespaces))
	for _, namespace := range namespaces {
		owned := backend
		if namespace != "" {
			owned, err = backend.ForNamespace(namespace)
			if err != nil {
				t.Fatal(err)
			}
		}
		records, err := owned.ReadLedger(ctx)
		if err != nil {
			t.Fatal("read immutable installed MFA rollout history", err)
		}
		result = append(result, records)
	}
	return result
}

type referenceMFAMaterialRolloutSnapshot struct {
	factorUsers, factors, codes, commands int
	history                               string
}

func observeReferenceMFAMaterialRollout(t *testing.T, ctx context.Context, f liveStores) referenceMFAMaterialRolloutSnapshot {
	t.Helper()
	var snapshot referenceMFAMaterialRolloutSnapshot
	err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(DISTINCT (tenant_id,user_id)) FROM identity_mfa.totp_factors),
 (SELECT count(*) FROM identity_mfa.totp_factors),
 (SELECT count(*) FROM identity_mfa.recovery_codes),
 (SELECT count(*) FROM identity.commands),
 encode(sha256(convert_to(jsonb_build_array(
 (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]') FROM identity.users r),
 (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]') FROM identity_mfa.factor_authorities r),
 (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]') FROM identity_mfa.totp_factors r),
 (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]') FROM identity_mfa.otp_factors r),
 (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]') FROM identity_mfa.factor_verifications r),
 (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]') FROM identity_mfa.otp_factor_verifications r),
 (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]') FROM identity_mfa.recovery_sets r),
 (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]') FROM identity_mfa.recovery_codes r),
 (SELECT COALESCE(jsonb_agg(jsonb_strip_nulls(to_jsonb(r)) ORDER BY jsonb_strip_nulls(to_jsonb(r))::text),'[]')
   FROM identity.commands r))::text,'UTF8')),'hex')`).Scan(
		&snapshot.factorUsers, &snapshot.factors, &snapshot.codes, &snapshot.commands, &snapshot.history)
	if err != nil || len(snapshot.history) != 64 {
		t.Fatal("observe populated MFA rollout custody without returning sensitive material", err)
	}
	return snapshot
}
