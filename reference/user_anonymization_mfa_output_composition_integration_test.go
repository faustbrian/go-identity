//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func composeReferenceMFAOutputCleanup(t *testing.T, workerConfigs []deliverypg.WorkerConfig, open func() (reference.StoreSet, error)) (reference.StoreSet, reference.FeatureSet) {
	t.Helper()
	stores, err := open()
	if err != nil {
		t.Fatal("compose selected MFA output cleanup", err)
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(bounded); err != nil {
			t.Error("close MFA output cleanup fixture", err)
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
