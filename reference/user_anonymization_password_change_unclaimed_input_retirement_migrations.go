package reference

import (
	"cmp"
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationNamespace
// is the native forward-only retirement and validation ledger.
const UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationNamespace = "identity_password_change_unclaimed_retirement"

const passwordChangeUnclaimedRetirementVersion = 5310

// UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationSource
// returns the two native phases after the Reference migration plan and its
// shared password-input guard history. Apply both before initializing a
// selected retirement worker. Neither phase disposes of existing input.
func (s StoreSet) UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationSource(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_password_change_unclaimed_input_migrations"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.passwordChangeUnclaimedHistory {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range catalog {
		if h.namespace == UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationNamespace {
			return fixedMigrationSource(slices.Clone(h.history)), nil
		}
	}
	return nil, identity.UnavailableError{}
}

func appendPasswordChangeUnclaimedInputRetirementHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	var base []migrations.Migration
	for _, h := range catalog {
		switch h.namespace {
		case "identity_user_anonymization", "identity_request_preparation_disposition":
			base = append(base, h.history...)
		}
	}
	slices.SortFunc(base, func(a, b migrations.Migration) int { return cmp.Compare(a.Version(), b.Version()) })
	full, err := (kernel.UserAnonymizePasswordChangeUnclaimedInputRetirementMigrationSource{
		Base: fixedMigrationSource(base), Version: passwordChangeUnclaimedRetirementVersion, ValidationVersion: passwordChangeUnclaimedRetirementVersion + 1,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationNamespace,
		history:   full[len(full)-2:],
		owners: map[migrations.Version]ModuleID{
			passwordChangeUnclaimedRetirementVersion:     "identity/postgres",
			passwordChangeUnclaimedRetirementVersion + 1: "identity/postgres",
		},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: passwordChangeUnclaimedRetirementVersion, schema: "identity",
			columns:     []string{"identity_command_id_claims.password_change_preparation_retired_by"},
			constraints: []string{"identity_command_id_claims.identity_password_change_preparation_retirement_shape"},
			functions:   []string{"guard_password_change_preparation_retirement", "require_password_change_unclaimed_preparation_erased"}}},
	}), nil
}
