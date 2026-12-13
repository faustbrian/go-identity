//go:build integration

package reference_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func prepareReferenceMFAReplacementOutputCleanup(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, useInstalledOutputHistory bool) *reference.UserAnonymizationMFAMaterialWorker {
	t.Helper()
	compose := func(enabled bool) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		selected := *c.UserAnonymization
		selectReferenceMFAMaterialCleanup(&selected, !enabled)
		configured := c
		configured.UserAnonymization = &selected
		stores, err := reference.ComposeStoresWithMFAReplacementOutputCleanup(configured, deps,
			reference.MFAReplacementOutputCleanupConfiguration{Enable: enabled, UseInstalledOutputHistory: useInstalledOutputHistory})
		if err != nil {
			t.Fatal("compose selected replacement-output cleanup", err)
		}
		t.Cleanup(func() {
			bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := stores.Close(bounded); err != nil {
				t.Error("close replacement-output cleanup fixture", err)
			}
		})
		providers, err := reference.ComposeProviders(stores)
		if err != nil {
			t.Fatal(err)
		}
		workers, err := reference.ComposeWorkers(stores, providers, workerConfigs...)
		if err != nil {
			t.Fatal(err)
		}
		features, err := reference.ComposeFeatures(stores, providers, workers)
		if err != nil {
			t.Fatal(err)
		}
		return stores, features
	}

	modules := []reference.ModuleID{"identity/postgres", "identity/mfa/postgres"}
	stores, retained := compose(false)
	if worker, err := retained.UserAnonymizationMFAMaterial(); !errors.As(err, new(identity.UnavailableError)) || worker != nil {
		t.Fatal("retained replacement-output history exposed a cleanup worker")
	}
	if err := retained.Initialize(ctx); err == nil {
		t.Fatal("replacement-output cleanup initialized without its migration history")
	}
	request := applyRequest(t, ctx, stores, modules)
	want := map[string]bool{}
	if !useInstalledOutputHistory {
		want = map[string]bool{
			"3706_identity_totp_replacement_output_numeric_disposition":          true,
			"3707_identity_totp_replacement_output_numeric_disposition_validate": true,
			"3708_identity_otp_replacement_output_disposition":                   true,
			"3709_identity_otp_replacement_output_disposition_validate":          true,
		}
	}
	for _, step := range request.Plan.Steps {
		if !strings.Contains(step.ID, "_replacement_output_") {
			continue
		}
		if !want[step.ID] || step.Owner != "identity/postgres" {
			t.Fatal("replacement-output rollout planned unexpected native history", step.ID)
		}
		delete(want, step.ID)
	}
	if len(want) != 0 {
		t.Fatal("replacement-output rollout omitted the expansion or validation history")
	}
	request.CommandID = "migration_mfa_replacement_output_01"
	var err error
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("mfa-replacement-output-real-rollout"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply replacement-output rollout phases", err)
	}
	if useInstalledOutputHistory {
		if _, cold := compose(true); cold.Initialize(ctx) == nil {
			t.Fatal("externally managed history bypassed physical replacement-output readiness")
		}
		installReferencePriorReplacementOutputHistories(t, ctx, deps)
	}
	if err := retained.Initialize(ctx); err != nil {
		t.Fatal("retained replacement-output history did not initialize after rollout", err)
	}
	activeStores, active := compose(true)
	plan, err := activeStores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if err != nil || len(plan.Plan.Steps) != 0 {
		t.Fatal("enabling replacement-output cleanup changed selected history", err)
	}
	if err := active.Initialize(ctx); err != nil {
		t.Fatal("initialize replacement-output cleanup after rollout", err)
	}
	worker, err := active.UserAnonymizationMFAMaterial()
	if err != nil || worker == nil {
		t.Fatal("initialized replacement-output cleanup did not expose material worker", err)
	}
	return worker
}

func installReferencePriorReplacementOutputHistories(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies) {
	t.Helper()
	db := stdlib.OpenDBFromPool(deps.PostgreSQL.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		namespace string
		source    migrations.Source
	}{
		{"identity_totp_replacement_output_disposition", kernel.UserAnonymizeTOTPReplacementOutputMigrationSource{Version: 1, ValidationVersion: 2}},
		{"identity_otp_replacement_output_disposition", kernel.UserAnonymizeOTPReplacementOutputMigrationSource{Version: 1, ValidationVersion: 2}},
	} {
		ledger, err := backend.ForNamespace(row.namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(row.source, ledger)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("install original external replacement-output history", err)
		}
	}
}
