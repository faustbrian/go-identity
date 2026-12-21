package identitytest_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/username"
)

func ExampleIdentitytestStoreUsernameConformance() {
	// Supply your existing fixture constructor. It persists only synthetic
	// user/username data in an isolated store and registers cleanup immediately.
	checkCanonicalLookup := func(t *testing.T, provision func(testing.TB, context.Context, identity.User, username.Record) (identity.UserDirectoryRepository, error)) {
		t.Helper()
		policy, err := username.NewPolicy(username.ReferencePolicySpec())
		if err != nil {
			t.Fatal(err)
		}
		factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceUsernameSeed) (identity.UserDirectoryRepository, error) {
			return provision(owner, ctx, seed.User, seed.Username)
		}
		if err := identitytest.IdentitytestStoreUsernameConformance(t, t.Context(), identitytest.StoreConformanceCanonicalUsernameLookup, policy, factory); err != nil {
			t.Fatal(err)
		}
	}
	_ = checkCanonicalLookup
}
