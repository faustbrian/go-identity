//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func referenceUsernameBoundsSelected(t *testing.T) bool {
	return t.Name() == "TestReferencePostgresUsernameConfiguredBoundsHTTPS" || t.Name() == "TestReferenceUsernameConfiguredBoundsNative"
}

// The ordinary complete native/HTTPS consumer is retained, changing only the
// explicitly selected username comparison/enrollment policy and input lengths.
func TestReferencePostgresUsernameConfiguredBoundsHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true})
}

func TestReferenceUsernameConfiguredBoundsNative(t *testing.T) {
	testReferenceUsernameNativeRegistration(t)
}

func composeUsernameBoundsFeatures(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, worker deliverypg.WorkerConfig) reference.FeatureSet {
	t.Helper()
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal("restart configured username graph", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, worker)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("restart configured username readiness", err)
	}
	return features
}
