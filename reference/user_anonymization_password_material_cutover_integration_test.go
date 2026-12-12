//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func composeReferencePasswordMaterialCutover(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig) (reference.StoreConfiguration, reference.StoreSet, reference.FeatureSet, reference.WorkerSet) {
	t.Helper()
	return composeReferencePasswordPrivacyCutover(t, c, deps, workerConfigs, func(selected *reference.UserAnonymizationConfiguration) {
		selected.PreparePasswordMaterialErasureHistory = false
		selected.EnablePasswordMaterialErasure = true
	})
}

func composeReferencePasswordPrivacyCutover(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, selectCutover func(*reference.UserAnonymizationConfiguration)) (reference.StoreConfiguration, reference.StoreSet, reference.FeatureSet, reference.WorkerSet) {
	t.Helper()
	selected := *c.UserAnonymization
	selectCutover(&selected)
	c.UserAnonymization = &selected
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(ctx); err != nil {
			t.Error(err)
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
	return c, stores, features, workers
}

func activateReferencePasswordMaterial(t *testing.T, ctx context.Context, prepare reference.StoreSet, prepared reference.FeatureSet, active reference.StoreSet, activated reference.FeatureSet) {
	t.Helper()
	if err := prepared.Initialize(ctx); err != nil {
		t.Fatal("prepared graph did not initialize with the original verifier constraint", err)
	}
	if worker, err := prepared.UserAnonymizationPasswordMaterial(); err == nil || worker != nil {
		t.Fatal("preparation alone exposed the current-verifier worker")
	}
	if err := activated.Initialize(ctx); err == nil {
		t.Fatal("selected verifier erasure initialized without committed cutover")
	}
	request := applyRequest(t, ctx, active, []reference.ModuleID{"identity/password/postgres"})
	if len(request.Plan.Steps) != 1 || request.Plan.Steps[0].ID != "72_identity_password_user_anonymize_material_cutover" {
		t.Fatal("post-validation activation did not isolate the native verifier cutover")
	}
	request.CommandID = "migration_password_material_cutover_01"
	key, err := identity.NewIdempotencyKey([]byte("password-material-original-cutover"))
	if err != nil {
		t.Fatal(err)
	}
	request.IdempotencyKey = key
	if result, err := active.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply separately authorized password verifier cutover fixture", err)
	}
	if err := prepare.Close(ctx); err != nil {
		t.Fatal("close superseded verifier preparation graph", err)
	}
}
