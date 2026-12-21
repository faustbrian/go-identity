//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/username"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestIdentitytestPostgresCanonicalUsernameLookup(t *testing.T) {
	policy, err := username.NewPolicy(username.ReferencePolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	if err := identitytest.IdentitytestStoreUsernameConformance(t, t.Context(), identitytest.StoreConformanceCanonicalUsernameLookup, policy, nativeCanonicalUsernameFixture); err != nil {
		t.Fatal(err)
	}
}

func TestIdentitytestPostgresCanonicalUsernameLookupRejectsWrongStoredKey(t *testing.T) {
	policy, err := username.NewPolicy(username.ReferencePolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	factory := func(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceUsernameSeed) (identity.UserDirectoryRepository, error) {
		other, err := policy.Canonicalize(ctx, "Synthetic.Other")
		if err != nil {
			return nil, err
		}
		seed.Username = other.Record()
		return nativeCanonicalUsernameFixture(owner, ctx, seed)
	}
	err = identitytest.IdentitytestStoreUsernameConformance(t, t.Context(), identitytest.StoreConformanceCanonicalUsernameLookup, policy, factory)
	if err == nil || err.Error() != "identitytest: store username conformance lookup mismatch" {
		t.Fatal("wrong native canonical key did not fail helper conformance")
	}
}

// Reuse the ordinary owned directory fixture and its exact cluster fence. The
// optional normalization migration stores the complete synthetic username
// record without creating an account, credential or authentication authority.
func nativeCanonicalUsernameFixture(owner testing.TB, ctx context.Context, seed identitytest.StoreConformanceUsernameSeed) (identity.UserDirectoryRepository, error) {
	owner.Helper()
	t, ok := owner.(*testing.T)
	if !ok {
		return nil, errors.New("canonical username fixture requires a test owner")
	}
	_, pool, repo := newAccountAuthorityStore(t)
	sqlDB := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	owner.Cleanup(func() {
		if err := sqlDB.Close(); err != nil {
			owner.Error("normalization fixture pool cleanup failed")
		}
	})
	backend, err := migrationdb.New(sqlDB)
	if err != nil {
		return nil, err
	}
	base := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	runner, err := migrations.NewRunner(IdentifierNormalizationMigrationSource{Base: base, Version: 13}, backend)
	if err != nil {
		return nil, err
	}
	if _, err := runner.Up(ctx); err != nil {
		return nil, err
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,$3,$4::numeric)`, string(seed.User.TenantID), string(seed.User.ID), string(seed.User.Status), strconv.FormatUint(seed.User.Version, 10)); err != nil {
		return nil, err
	}
	stored := identity.Identifier{ID: "synthetic-username", UserID: seed.User.ID, Kind: identity.IdentifierUsername, CanonicalValue: seed.Username.Canonical, DisplayValue: seed.Username.Display, Version: 1, NormalizationProfile: string(seed.Username.ProfileID), NormalizationVersion: seed.Username.ProfileVersion}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,version,verification_state,verification_version,normalization_profile,normalization_version) VALUES($1,$2,$3,$4,$5,$6,1,1,1,$7,$8::numeric)`, string(seed.User.TenantID), string(stored.UserID), string(stored.ID), string(stored.Kind), stored.CanonicalValue, stored.DisplayValue, stored.NormalizationProfile, strconv.FormatUint(uint64(stored.NormalizationVersion), 10)); err != nil {
		return nil, err
	}
	state, err := repo.GetIdentifierState(ctx, identity.IdentifierQuery{TenantID: seed.User.TenantID, UserID: seed.User.ID, MaximumIdentifiers: 1})
	if err != nil {
		return nil, err
	}
	if len(state.Identifiers) != 1 || state.Identifiers[0] != stored {
		return nil, errors.New("canonical username fixture did not preserve the complete synthetic identifier")
	}
	return repo, nil
}
