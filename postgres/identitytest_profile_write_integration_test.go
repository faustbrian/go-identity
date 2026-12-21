//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestPostgresProfileWrite(t *testing.T) {
	if err := identitytest.IdentitytestStoreProfileWriteConformance(t, t.Context(), nativeProfileWriteFixture); err != nil {
		t.Fatal(err)
	}
}

func nativeProfileWriteFixture(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceProfileWriteSeed) (*identity.ProfileService, identity.ProfileRepository, identitytest.UserSaveRequest, error) {
	owner.Helper()
	t, ok := owner.(*testing.T)
	if !ok {
		return nil, nil, identitytest.UserSaveRequest{}, errors.New("profile write fixture requires a test owner")
	}
	_, pool, _ := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE)`); err != nil {
		return nil, nil, identitytest.UserSaveRequest{}, err
	}
	fixture := newProfileUpdateFixture(t, pool, []string{"https://profiles.example.invalid"})
	// Match the existing profile-join fixture's ordinary stored-data setup;
	// this neither authenticates a subject nor provisions credentials.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,$3,$4::numeric)`, string(seed.User.TenantID), string(seed.User.ID), string(seed.User.Status), strconv.FormatUint(seed.User.Version, 10)); err != nil {
		return nil, nil, identitytest.UserSaveRequest{}, err
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_profiles(tenant_id,user_id,name,image) VALUES($1,$2,$3,$4)`, string(seed.User.TenantID), string(seed.User.ID), seed.Name, seed.Image); err != nil {
		return nil, nil, identitytest.UserSaveRequest{}, err
	}
	binding := codecBinding()
	binding.TenantID, binding.UserID = seed.User.TenantID, seed.User.ID
	binding.ActorID, binding.OperationID = identity.ActorID(seed.User.ID), "identity.profile.update"
	_, caller := queryInputs(binding)
	caller.PolicyRevision = 1
	return fixture.service, fixture.repo, identitytest.UserSaveRequest{
		TenantID: seed.User.TenantID, Context: caller, IdempotencyKey: seed.CommandID,
		SchemaVersion: fixture.schema.Version, ExpectedVersion: seed.User.Version, Name: seed.UpdatedName,
	}, nil
}
