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

func TestIdentitytestPostgresProfileJoin(t *testing.T) {
	if err := identitytest.IdentitytestStoreProfileConformance(t, t.Context(), identitytest.StoreConformanceProfileJoin, nativeProfileJoinFixture); err != nil {
		t.Fatal(err)
	}
}

func TestIdentitytestPostgresProfileJoinRejectsMissingStoredImage(t *testing.T) {
	factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceProfileSeed) (identity.UserDirectoryRepository, identity.ProfileRepository, error) {
		seed.Image = ""
		return nativeProfileJoinFixture(owner, ctx, seed)
	}
	err := identitytest.IdentitytestStoreProfileConformance(t, t.Context(), identitytest.StoreConformanceProfileJoin, factory)
	if err == nil || err.Error() != "identitytest: store profile conformance profile projection mismatch" {
		t.Fatal("missing stored image did not fail the native profile contract")
	}
}

// Reuse the owned database fixture, including its exact data-directory fence
// and bounded cleanup. These synthetic rows grant no authentication authority;
// the stored image is inert data and is never fetched.
func nativeProfileJoinFixture(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceProfileSeed) (identity.UserDirectoryRepository, identity.ProfileRepository, error) {
	owner.Helper()
	t, ok := owner.(*testing.T)
	if !ok {
		return nil, nil, errors.New("profile join fixture requires a test owner")
	}
	_, pool, _ := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,$3,$4::numeric)`, string(seed.User.TenantID), string(seed.User.ID), string(seed.User.Status), strconv.FormatUint(seed.User.Version, 10)); err != nil {
		return nil, nil, err
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_profiles(tenant_id,user_id,name,image) VALUES($1,$2,$3,$4)`, string(seed.User.TenantID), string(seed.User.ID), seed.Name, seed.Image); err != nil {
		return nil, nil, err
	}
	schema := storageSchema()
	repo, err := NewRepository(pool, Config{
		MaximumDuration:  2 * time.Second,
		AttributeSchemas: []identity.AttributeSchema{schema},
		ProfileSchema:    ProfileSchemaRef{ID: schema.ID, Version: schema.Version},
	})
	if err != nil {
		return nil, nil, err
	}
	return repo, repo, nil
}
