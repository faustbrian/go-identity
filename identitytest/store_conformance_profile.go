package identitytest

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// StoreConformanceProfileSeed describes one isolated active user at aggregate
// version two, representing ordinary fixture creation followed by one profile
// update. User and tenant IDs are generated independently for each invocation.
// Name and Image are synthetic stored values; the image URI must never be
// fetched. The seed contains no credentials, authorization or write authority.
type StoreConformanceProfileSeed struct {
	User  identity.User
	Name  string
	Image string
}

// StoreConformanceProfileFactory provisions exactly the supplied profile seed
// in a new disposable store through the consumer's existing supported fixture
// path. The directory and profile ports must observe the same store and seed;
// the seeded tenant must contain exactly the supplied active user. Register
// cleanup of each acquired resource immediately with owner.Cleanup before
// subsequent fallible work. Cleanup has its own bounded lifetime, including
// on partial setup or cancellation. The toolkit does not acquire or verify
// store isolation and cannot safely accept a shared or production store.
type StoreConformanceProfileFactory func(owner testing.TB, ctx context.Context, seed StoreConformanceProfileSeed) (identity.UserDirectoryRepository, identity.ProfileRepository, error)

// IdentitytestStoreProfileConformance runs the explicitly selected profile
// join contract against a fresh consumer-owned fixture. It reads the exact
// directory user, the matching single-user directory page, and the same profile
// with two explicit field selections, checking consistent IDs and aggregate
// version. It returns a fixed diagnostic on mismatch; fail the owning test on
// any error. The factory owns all setup and cleanup, including any directory
// snapshot materialized by List. The operation has a one-minute bound or an
// earlier caller deadline and never writes users/profiles or grants authority.
func IdentitytestStoreProfileConformance(owner testing.TB, ctx context.Context, capability StoreConformanceCapability, factory StoreConformanceProfileFactory) error {
	if !testing.Testing() || storeConformanceNil(owner) {
		return identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if storeConformanceNil(ctx) || capability != StoreConformanceProfileJoin || factory == nil {
		return identity.InvalidInputError{Field: "store_profile_conformance_configuration"}
	}
	ownerContext := owner.Context()
	if err := ownerContext.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	stopOwnerCancellation := context.AfterFunc(ownerContext, cancel)
	defer stopOwnerCancellation()
	if err := ctx.Err(); err != nil {
		return err
	}
	seed, err := newStoreConformanceProfileSeed()
	if err != nil {
		return err
	}
	directory, profiles, err := factory(owner, ctx, seed)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || storeConformanceNil(directory) || storeConformanceNil(profiles) {
		return errors.New("identitytest: store profile conformance fixture setup failed")
	}
	return checkStoreConformanceProfileJoin(ctx, directory, profiles, seed)
}

func newStoreConformanceProfileSeed() (StoreConformanceProfileSeed, error) {
	tenant, err := identity.NewSubjectID()
	if err != nil {
		return StoreConformanceProfileSeed{}, err
	}
	user, err := identity.NewSubjectID()
	if err != nil {
		return StoreConformanceProfileSeed{}, err
	}
	if tenant == user {
		return StoreConformanceProfileSeed{}, errors.New("identitytest: store profile conformance seed collision")
	}
	return StoreConformanceProfileSeed{
		User:  identity.User{ID: identity.UserID(user), TenantID: identity.TenantID(tenant), Status: identity.StatusActive, Version: 2},
		Name:  "Synthetic directory profile",
		Image: "https://profiles.example.invalid/synthetic.png",
	}, nil
}

func checkStoreConformanceProfileJoin(ctx context.Context, directory identity.UserDirectoryRepository, profiles identity.ProfileRepository, seed StoreConformanceProfileSeed) error {
	user, err := directory.Get(ctx, identity.GetUserQuery{TenantID: seed.User.TenantID, UserID: seed.User.ID})
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || user != seed.User {
		return errors.New("identitytest: store profile conformance directory get mismatch")
	}
	page, err := directory.List(ctx, identity.ListUsersQuery{
		TenantID:  seed.User.TenantID,
		Filters:   identity.UserListFilters{Statuses: []identity.Status{identity.StatusActive}},
		Limit:     1,
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	})
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || len(page.Users) != 1 || page.Users[0] != seed.User || page.Next != (identity.Cursor{}) {
		return errors.New("identitytest: store profile conformance directory list mismatch")
	}

	// The first projection observes the actual stored image so the second can
	// distinguish a correctly omitted image from a missing fixture value.
	for _, projection := range []struct {
		fields []identity.FieldName
		image  string
	}{
		{[]identity.FieldName{{Value: "name"}, {Value: "image"}}, seed.Image},
		{[]identity.FieldName{{Value: "name"}}, ""},
	} {
		record, err := profiles.GetProfile(ctx, identity.ProfileQuery{TenantID: seed.User.TenantID, UserID: seed.User.ID, Fields: projection.fields})
		if cancelled := ctx.Err(); cancelled != nil {
			return cancelled
		}
		if err != nil || record.User != seed.User || record.Profile.ID != seed.User.ID || record.Profile.TenantID != seed.User.TenantID || record.Profile.Version != seed.User.Version {
			return errors.New("identitytest: store profile conformance profile aggregate mismatch")
		}
		if record.Profile.Name != seed.Name || record.Profile.Image != projection.image || len(record.Profile.AdditionalFields) != 0 {
			return errors.New("identitytest: store profile conformance profile projection mismatch")
		}
	}
	return nil
}
