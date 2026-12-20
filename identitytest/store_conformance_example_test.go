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
