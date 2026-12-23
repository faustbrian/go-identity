//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// TestIdentitytestPostgresStoreConformance runs the identitytest
// store-conformance directory suites against the native repository. Seeds
// are created through the native user-creation Work, so the numeric-ID and
// UUID suites prove the creation-to-read round trip, not only reads. Each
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
// is sensitive: a store missing one seeded user fails the get comparison,
// not fixture setup.
func TestIdentitytestPostgresStoreConformanceDetectsMissingUser(t *testing.T) {
	factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
		return nativeStoreConformanceFixtureUsers(owner, ctx, seed.Users[:1])
	}
	err := identitytest.IdentitytestStoreConformance(t, t.Context(), identitytest.StoreConformanceDirectoryReads, factory)
	if err == nil || err.Error() != "identitytest: store conformance get mismatch" {
		t.Fatal("a store missing a seeded user did not fail the get comparison", err)
	}
}

func nativeStoreConformanceFixture(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceSeed) (identity.UserDirectoryRepository, error) {
	return nativeStoreConformanceFixtureUsers(owner, ctx, seed.Users[:])
}

// The seed is created through the existing native user-creation service and
// Work against the owned database; the synthetic users carry no credentials.
func nativeStoreConformanceFixtureUsers(owner testing.TB, ctx context.Context, users []identity.User) (identity.UserDirectoryRepository, error) {
	owner.Helper()
	t, ok := owner.(*testing.T)
	if !ok {
		return nil, errors.New("store conformance fixture requires a test owner")
	}
	_, pool, _ := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE)`); err != nil {
		return nil, err
	}
	fixture := newProfileUpdateFixture(t, pool, []string{"https://profiles.example.invalid"})
	for _, u := range users {
		command, err := identity.NewCommandID()
		if err != nil {
			return nil, err
		}
		b := codecBinding()
		b.CommandID, b.TenantID, b.UserID = command, u.TenantID, u.ID
		b.ActorID, b.OperationID = identity.ActorID(u.ID), "identity.user.create"
		_, scope := queryInputs(b)
		scope.PolicyRevision = 1
		scope.Request.Subject = authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(u.ID)}
		created, err := fixture.creation.UserCreate(ctx, identity.UserCreateRequest{CommandID: command, TenantID: u.TenantID, UserID: u.ID, SchemaVersion: 1, Fields: storageValues(), ActorScope: scope, CorrelationID: string(command)})
		if err != nil {
			return nil, err
		}
		if created.CommitOutcome != identity.CommitOutcomeCommitted || created.User != u {
			return nil, errors.New("native creation did not produce the seeded user")
		}
	}
	return fixture.repo, nil
}
