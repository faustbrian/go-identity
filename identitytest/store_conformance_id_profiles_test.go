package identitytest_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestStoreConformanceIDProfilesOwnIndependentFixtures(t *testing.T) {
	profiles := []struct {
		name       string
		capability identitytest.StoreConformanceCapability
		ids        [2]identity.UserID
	}{
		{"numeric", identitytest.StoreConformanceNumericIDs, [2]identity.UserID{"9", "10"}},
		{"uuid", identitytest.StoreConformanceUUIDs, [2]identity.UserID{"f47ac10b-58cc-4372-a567-0e02b2c3d479", "00112233-4455-4677-8899-aabbccddeeff"}},
	}
	type fixtureWitness struct {
		tenant    identity.TenantID
		directory string
	}
	const repetitions = 2
	fixtures := make(chan fixtureWitness, repetitions*len(profiles))
	t.Run("disposable fixtures", func(t *testing.T) {
		for _, profile := range profiles {
			for range repetitions {
				t.Run(profile.name, func(t *testing.T) {
					t.Parallel()
					factory := func(owner testing.TB, _ context.Context, seed identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
						if owner != t {
							t.Fatal("fixture did not receive its own test owner")
						}
						if _, err := identity.ParseSubjectID(string(seed.TenantID)); err != nil {
							t.Fatal("fixture lost its independent synthetic tenant")
						}
						if got := [2]identity.UserID{seed.Users[0].ID, seed.Users[1].ID}; got != profile.ids {
							t.Fatal("selected capability did not preserve the exact synthetic ID format")
						}
						fixtures <- fixtureWitness{tenant: seed.TenantID, directory: owner.TempDir()}
						return directoryReadTranscript(owner, seed), nil
					}
					if err := identitytest.IdentitytestStoreConformance(t, t.Context(), profile.capability, factory); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	})
	close(fixtures)
	tenants := make(map[identity.TenantID]bool)
	directories := make(map[string]bool)
	for fixture := range fixtures {
		if tenants[fixture.tenant] || directories[fixture.directory] {
			t.Fatal("two ID profile invocations reused a fixture namespace")
		}
		tenants[fixture.tenant], directories[fixture.directory] = true, true
		if _, err := os.Stat(fixture.directory); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("individual factory cleanup did not remove its test-owned directory")
		}
	}
	if len(tenants) != repetitions*len(profiles) {
		t.Fatal("not all selected profiles created independent fixtures")
	}
}

func TestIdentitytestStoreConformanceNumericIDsRejectNumericPageOrder(t *testing.T) {
	factory := func(owner testing.TB, _ context.Context, seed identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
		fixture := directoryReadTranscript(owner, seed)
		original := fixture.list
		fixture.list = func(ctx context.Context, q identity.ListUsersQuery) (identity.UserPage, error) {
			page, err := original(ctx, q)
			if q.Cursor == (identity.Cursor{}) {
				// Numeric ordering places 9 before 10, contrary to the directory's
				// explicit bytewise ordering contract for canonical UserID strings.
				page.Users[0] = seed.Users[0]
			}
			return page, err
		}
		return fixture, nil
	}
	err := identitytest.IdentitytestStoreConformance(t, t.Context(), identitytest.StoreConformanceNumericIDs, factory)
	if err == nil || !strings.Contains(err.Error(), "first page mismatch") {
		t.Fatal("numeric profile did not detect the wrong bytewise directory order")
	}
}

func TestIdentitytestStoreConformanceUUIDsRejectRepresentationChange(t *testing.T) {
	factory := func(owner testing.TB, _ context.Context, seed identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
		fixture := directoryReadTranscript(owner, seed)
		original := fixture.get
		fixture.get = func(ctx context.Context, q identity.GetUserQuery) (identity.User, error) {
			user, err := original(ctx, q)
			user.ID = identity.UserID(strings.ToUpper(string(user.ID)))
			return user, err
		}
		return fixture, nil
	}
	err := identitytest.IdentitytestStoreConformance(t, t.Context(), identitytest.StoreConformanceUUIDs, factory)
	if err == nil || !strings.Contains(err.Error(), "get mismatch") {
		t.Fatal("UUID profile did not detect a change to the original canonical representation")
	}
}
