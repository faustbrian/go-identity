//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestIdentitytestPostgresStoreConformance runs the identitytest
// store-conformance directory suites against the native repository. Each
// run gets its own owned database through the existing fixture.
func TestIdentitytestPostgresStoreConformance(t *testing.T) {
	for name, capability := range map[string]identitytest.StoreConformanceCapability{
		"directory reads": identitytest.StoreConformanceDirectoryReads,
		"numeric IDs":     identitytest.StoreConformanceNumericIDs,
		"UUIDs":           identitytest.StoreConformanceUUIDs,
	} {
		t.Run(name, func(t *testing.T) {
			if err := identitytest.IdentitytestStoreConformance(t, t.Context(), capability, nativeStoreConformanceFixture); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestIdentitytestPostgresStoreConformanceDetectsMissingUser proves the suite
// is sensitive: a store missing one seeded user fails it.
func TestIdentitytestPostgresStoreConformanceDetectsMissingUser(t *testing.T) {
	factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
		return nativeStoreConformanceFixtureUsers(owner, ctx, seed.Users[:1])
	}
	if err := identitytest.IdentitytestStoreConformance(t, t.Context(), identitytest.StoreConformanceDirectoryReads, factory); err == nil {
		t.Fatal("a store missing a seeded user passed the directory suite")
	}
}

func nativeStoreConformanceFixture(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
	return nativeStoreConformanceFixtureUsers(owner, ctx, seed.Users[:])
}

// The seed is provisioned with the same direct inserts as the existing
// profile-join fixture; the synthetic rows carry no credentials or authority.
func nativeStoreConformanceFixtureUsers(owner testing.TB, ctx context.Context, users []identity.User) (identity.UserDirectoryRepository, error) {
	owner.Helper()
	t, ok := owner.(*testing.T)
	if !ok {
		return nil, errors.New("store conformance fixture requires a test owner")
	}
	_, pool, _ := newAccountAuthorityStore(t)
	for _, u := range users {
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,$3,$4::numeric)`, string(u.TenantID), string(u.ID), string(u.Status), strconv.FormatUint(u.Version, 10)); err != nil {
			return nil, err
		}
	}
	schema := storageSchema()
	return NewRepository(pool, Config{
		MaximumDuration:  2 * time.Second,
		AttributeSchemas: []identity.AttributeSchema{schema},
		ProfileSchema:    ProfileSchemaRef{ID: schema.ID, Version: schema.Version},
	})
}
