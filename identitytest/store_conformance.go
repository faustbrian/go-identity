package identitytest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// StoreConformanceCapability selects a supported repository contract. The zero
// value does not declare any capability.
type StoreConformanceCapability uint8

const (
	// StoreConformanceDirectoryReads checks the structural user directory Get
	// and List ports, including ordered, two-page continuation. It does not
	// exercise authorization, mutations, joins or identifier lookup.
	StoreConformanceDirectoryReads StoreConformanceCapability = 1

	// StoreConformanceNumericIDs checks the same directory ports with the
	// canonical decimal user IDs 9 and 10. Only select it for a consumer whose
	// ID policy supports these IDs. Directory ordering is bytewise, not numeric.
	StoreConformanceNumericIDs StoreConformanceCapability = 2

	// StoreConformanceUUIDs checks the same ports with two fixed canonical
	// lowercase UUIDv4 user IDs. Only select it when the consumer's ID policy
	// supports that representation unchanged.
	StoreConformanceUUIDs StoreConformanceCapability = 3

	// StoreConformanceProfileJoin checks the directory and profile aggregate
	// reads through IdentitytestStoreProfileConformance and its separate
	// profile factory. It is not a directory-only capability.
	StoreConformanceProfileJoin StoreConformanceCapability = 4
)

// StoreConformanceSeed is the exact disposable directory data to provision.
// Users contains two distinct active users at version one in the same tenant,
// in reverse bytewise ID order. A tenant ID is generated for each call. The
// directory-read capability also generates both user IDs independently; the
// numeric and UUID capabilities use fixed IDs to test exact representation.
// Each call requires its own disposable store namespace, including when those
// fixed IDs recur. The seed contains no credentials or authorization context.
type StoreConformanceSeed struct {
	TenantID identity.TenantID
	Users    [2]identity.User
}

// StoreConformanceFactory opens a new test-owned, isolated store and provisions
// exactly the supplied seed through its existing fixture's supported creation
// path. It must not reuse a shared or production store. Register the cleanup of
// each acquired resource immediately with owner.Cleanup, before any subsequent
// acquisition or fallible setup, so partial setup, failure and cancellation
// retain the same owner. Cleanup must use its own bounded lifetime, not the
// canceled profile context. The caller implements this contract; the toolkit
// has no way to establish isolation of a store supplied by the factory.
type StoreConformanceFactory func(owner testing.TB, ctx context.Context, seed StoreConformanceSeed) (identity.UserDirectoryRepository, error)

// IdentitytestStoreConformance runs one explicitly declared contract against a
// fresh consumer-owned fixture and returns a fixed diagnostic on a mismatch.
// The caller should fail its test on any error. Each call invokes the factory
// once with an independent synthetic tenant, the selected ID profile, and a
// context bounded to one minute or an earlier caller deadline. The factory's
// own test cleanup removes resources, including directory snapshots
// materialized by List.
// This function requires a testing owner and never opens a database, constructs
// authority, mutates directory users or takes custody of cleanup.
func IdentitytestStoreConformance(owner testing.TB, ctx context.Context, capability StoreConformanceCapability, factory StoreConformanceFactory) error {
	if !testing.Testing() || storeConformanceNil(owner) {
		return identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if storeConformanceNil(ctx) || factory == nil {
		return identity.InvalidInputError{Field: "store_conformance_configuration"}
	}
	switch capability {
	case StoreConformanceDirectoryReads, StoreConformanceNumericIDs, StoreConformanceUUIDs:
	case StoreConformanceProfileJoin, StoreConformanceCanonicalUsernameLookup:
		// These capabilities have their own conformance entrypoints.
		return identity.InvalidInputError{Field: "store_conformance_configuration"}
	default:
		return identity.InvalidInputError{Field: "store_conformance_configuration"}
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
	seed, err := newStoreConformanceSeed(capability)
	if err != nil {
		return err
	}
	repo, err := factory(owner, ctx, seed)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || storeConformanceNil(repo) {
		return errors.New("identitytest: store conformance fixture setup failed")
	}
	return checkStoreConformanceDirectoryReads(ctx, repo, seed)
}

func newStoreConformanceSeed(capability StoreConformanceCapability) (StoreConformanceSeed, error) {
	tenant, err := identity.NewSubjectID()
	if err != nil {
		return StoreConformanceSeed{}, err
	}
	first, second, err := storeConformanceUserIDs(capability)
	if err != nil {
		return StoreConformanceSeed{}, err
	}
	if identity.UserID(tenant) == first || identity.UserID(tenant) == second || first == second {
		return StoreConformanceSeed{}, errors.New("identitytest: store conformance seed collision")
	}
	if first < second {
		first, second = second, first
	}
	seed := StoreConformanceSeed{TenantID: identity.TenantID(tenant)}
	seed.Users = [2]identity.User{
		{ID: first, TenantID: seed.TenantID, Status: identity.StatusActive, Version: 1},
		{ID: second, TenantID: seed.TenantID, Status: identity.StatusActive, Version: 1},
	}
	return seed, nil
}

func storeConformanceUserIDs(capability StoreConformanceCapability) (identity.UserID, identity.UserID, error) {
	switch capability {
	case StoreConformanceDirectoryReads:
		first, err := identity.NewSubjectID()
		if err != nil {
			return "", "", err
		}
		second, err := identity.NewSubjectID()
		if err != nil {
			return "", "", err
		}
		return identity.UserID(first), identity.UserID(second), nil
	case StoreConformanceNumericIDs:
		return "9", "10", nil
	case StoreConformanceUUIDs:
		// Both fixed UUIDv4 values retain lowercase hex and hyphens; the
		// second's leading zeros make lossy representation changes visible.
		return "f47ac10b-58cc-4372-a567-0e02b2c3d479", "00112233-4455-4677-8899-aabbccddeeff", nil
	case StoreConformanceProfileJoin, StoreConformanceCanonicalUsernameLookup:
		return "", "", identity.InvalidInputError{Field: "store_conformance_configuration"}
	default:
		return "", "", identity.InvalidInputError{Field: "store_conformance_configuration"}
	}
}

func checkStoreConformanceDirectoryReads(ctx context.Context, repo identity.UserDirectoryRepository, seed StoreConformanceSeed) error {
	for _, expected := range seed.Users {
		actual, err := repo.Get(ctx, identity.GetUserQuery{TenantID: seed.TenantID, UserID: expected.ID})
		if cancelled := ctx.Err(); cancelled != nil {
			return cancelled
		}
		if err != nil || actual != expected {
			return errors.New("identitytest: store conformance get mismatch")
		}
	}

	// ListUsersQuery requires continuations to retain the original expiry and
	// filters. The reverse-order seed makes accidental insertion order visible.
	query := identity.ListUsersQuery{
		TenantID:  seed.TenantID,
		Filters:   identity.UserListFilters{Statuses: []identity.Status{identity.StatusActive}},
		Limit:     1,
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	}
	first, err := repo.List(ctx, query)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || len(first.Users) != 1 || first.Users[0] != seed.Users[1] || first.Next.Position() != 1 || first.Next.SnapshotID() == "" {
		return errors.New("identitytest: store conformance first page mismatch")
	}
	query.Filters.Statuses = []identity.Status{identity.StatusActive}
	query.Cursor = first.Next
	second, err := repo.List(ctx, query)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	if err != nil || len(second.Users) != 1 || second.Users[0] != seed.Users[0] || second.Next != (identity.Cursor{}) {
		return errors.New("identitytest: store conformance second page mismatch")
	}
	return nil
}

func storeConformanceNil(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	if kind := v.Kind(); kind == reflect.Chan || kind == reflect.Func || kind == reflect.Interface || kind == reflect.Map || kind == reflect.Pointer || kind == reflect.Slice {
		return v.IsNil()
	}
	return false
}
