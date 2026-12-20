package identitytest_test

import (
	"testing"

	"github.com/faustbrian/go-identity/identitytest"
)

func ExampleIdentitytestStoreProfileConformance() {
	// Provide your existing disposable profile fixture. It must provision the
	// supplied aggregate and return directory and profile ports observing the
	// same store, with each resource's cleanup registered on the owning test.
	checkJoin := func(t *testing.T, factory identitytest.StoreConformanceProfileFactory) {
		t.Helper()
		t.Run("profile aggregate", func(t *testing.T) {
			if err := identitytest.IdentitytestStoreProfileConformance(t, t.Context(), identitytest.StoreConformanceProfileJoin, factory); err != nil {
				t.Fatal(err)
			}
		})
	}
	_ = checkJoin
}
