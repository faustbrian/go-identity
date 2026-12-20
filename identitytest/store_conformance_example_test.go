package identitytest_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func ExampleIdentitytestStoreConformance() {
	// Provide your existing disposable fixture constructor. It owns provisioning
	// the exact two synthetic users and registering cleanup on the supplied test.
	checkDirectory := func(t *testing.T, provision func(testing.TB, context.Context, [2]identity.User) (identity.UserDirectoryRepository, error)) {
		t.Helper()
		t.Run("directory", func(t *testing.T) {
			t.Parallel()
			factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
				return provision(owner, ctx, seed.Users)
			}
			if err := identitytest.IdentitytestStoreConformance(t, t.Context(), identitytest.StoreConformanceDirectoryReads, factory); err != nil {
				t.Fatal(err)
			}
		})
	}
	_ = checkDirectory
}

func ExampleIdentitytestStoreConformance_idFormats() {
	// Each fixture must explicitly support its selected canonical ID policy
	// and create a new isolated store, even though its synthetic IDs recur.
	checkNumericAndUUID := func(t *testing.T, numeric, uuid identitytest.StoreConformanceFactory) {
		t.Helper()
		t.Run("numeric IDs", func(t *testing.T) {
			if err := identitytest.IdentitytestStoreConformance(t, t.Context(), identitytest.StoreConformanceNumericIDs, numeric); err != nil {
				t.Fatal(err)
			}
		})
		t.Run("UUIDs", func(t *testing.T) {
			if err := identitytest.IdentitytestStoreConformance(t, t.Context(), identitytest.StoreConformanceUUIDs, uuid); err != nil {
				t.Fatal(err)
			}
		})
	}
	_ = checkNumericAndUUID
}
