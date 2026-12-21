package identitytest

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/username"
)

// StoreConformanceCanonicalUsernameLookup selects normalization followed by
// exact username directory lookup. It requires the separate username factory
// and IdentitytestStoreUsernameConformance, not the directory-only factory.
const StoreConformanceCanonicalUsernameLookup StoreConformanceCapability = 5

// StoreConformanceUsernameSeed contains one active synthetic user at version
// one and its exact username persistence record under the selected policy.
// Tenant and user IDs are independently generated for each call. The fixed
// synthetic username may recur, so every factory call needs an isolated store.
// No account, credential, session or authorization data is supplied.
type StoreConformanceUsernameSeed struct {
	User     identity.User
	Username username.Record
}

// StoreConformanceUsernameFactory provisions exactly the supplied user and
// username record through an existing supported disposable fixture path. The
// seeded tenant contains only that user and username; preserve the complete
// canonical/profile/display record. Register each resource's cleanup immediately
// on owner before further fallible setup, including List snapshots. Cleanup
// needs its own bounded lifetime, not the possibly canceled profile context.
// The toolkit cannot establish isolation of a caller-supplied store; shared or
// production stores are not supported.
type StoreConformanceUsernameFactory func(owner testing.TB, ctx context.Context, seed StoreConformanceUsernameSeed) (identity.UserDirectoryRepository, error)

// IdentitytestStoreUsernameConformance canonicalizes two distinct ordinary
// synthetic case spellings with the explicitly selected public username policy,
// then checks that both exact username filters return the supplied fixture user.
// A distinct canonical username must return no row. This is normalization before
// exact lookup, not raw case-insensitive repository support, enrollment,
// uniqueness, authentication or authorization conformance. Only synthetic data
// is used; the helper opens no connection and provisions no user or identifier.
// Fail the owning test on any error. Diagnostics never disclose adapter errors.
// Calls are bounded to one minute or an earlier caller/owner deadline; the
// factory owns setup and cleanup even on partial setup or cancellation.
func IdentitytestStoreUsernameConformance(owner testing.TB, ctx context.Context, capability StoreConformanceCapability, policy *username.Policy, factory StoreConformanceUsernameFactory) error {
	if !testing.Testing() || storeConformanceNil(owner) {
		return identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if storeConformanceNil(ctx) || capability != StoreConformanceCanonicalUsernameLookup || policy.ProfileID() == "" || factory == nil {
		return identity.InvalidInputError{Field: "store_username_conformance_configuration"}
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

	first, err := policy.Canonicalize(ctx, "Synthetic.User")
	if err != nil {
		return storeUsernameCanonicalizationError(ctx)
	}
	second, err := policy.Canonicalize(ctx, "sYNTHETIC.uSER")
	if err != nil || !first.Equal(second) {
		return storeUsernameCanonicalizationError(ctx)
	}
	absent, err := policy.Canonicalize(ctx, "Synthetic.Other")
	if err != nil || absent.Equal(first) {
		return storeUsernameCanonicalizationError(ctx)
	}
	tenantID, err := identity.NewSubjectID()
	if err != nil {
		return err
	}
	userID, err := identity.NewSubjectID()
	if err != nil {
		return err
	}
	if tenantID == userID {
		return errors.New("identitytest: store username conformance seed collision")
	}
	seed := StoreConformanceUsernameSeed{
		User:     identity.User{ID: identity.UserID(userID), TenantID: identity.TenantID(tenantID), Status: identity.StatusActive, Version: 1},
		Username: first.Record(),
	}
	directory, err := factory(owner, ctx, seed)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || storeConformanceNil(directory) {
		return errors.New("identitytest: store username conformance fixture setup failed")
	}
	for _, name := range []username.Name{first, second, absent} {
		page, err := directory.List(ctx, identity.ListUsersQuery{
			TenantID: seed.User.TenantID,
			Filters: identity.UserListFilters{
				Statuses:            []identity.Status{identity.StatusActive},
				IdentifierKind:      identity.IdentifierUsername,
				CanonicalIdentifier: name.Record().Canonical,
			},
			Limit:     1,
			ExpiresAt: time.Now().UTC().Add(time.Minute),
		})
		if cancelled := ctx.Err(); cancelled != nil {
			return cancelled
		}
		if err != nil || page.Next != (identity.Cursor{}) {
			return errors.New("identitytest: store username conformance lookup mismatch")
		}
		if name.Equal(absent) {
			if len(page.Users) != 0 {
				return errors.New("identitytest: store username conformance lookup mismatch")
			}
			continue
		}
		if len(page.Users) != 1 || page.Users[0] != seed.User {
			return errors.New("identitytest: store username conformance lookup mismatch")
		}
	}
	return nil
}

func storeUsernameCanonicalizationError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New("identitytest: store username conformance canonicalization mismatch")
}
