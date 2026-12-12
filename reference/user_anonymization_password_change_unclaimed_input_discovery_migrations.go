package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationNamespace
// retains the native observation fence and index in their original history.
const UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationNamespace = "identity_pw_change_input_observation"

const passwordChangeInputObservationVersion = 5300

// UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationSource
// returns the existing writer fence and separate concurrent index. Apply
// them after the shared Reference plan and before initializing discovery.
// The source installs no new material or retirement marker.
func (s StoreSet) UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationSource(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_password_change_unclaimed_input_discovery_migrations"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.passwordChangeInputObservationHistory {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range catalog {
		if h.namespace == UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationNamespace {
			return fixedMigrationSource(slices.Clone(h.history)), nil
		}
	}
	return nil, identity.UnavailableError{}
}

func appendPasswordChangeUnclaimedInputDiscoveryHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	var base []migrations.Migration
	for _, h := range catalog {
		if h.namespace == "identity_request_preparation_disposition" {
			base = h.history
			break
		}
	}
	full, err := (kernel.UserAnonymizePasswordChangeInputObservationMigrationSource{
		Base: fixedMigrationSource(base), Version: passwordChangeInputObservationVersion, IndexVersion: passwordChangeInputObservationVersion + 1,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationNamespace,
		history:   full[len(full)-2:],
		owners: map[migrations.Version]ModuleID{
			passwordChangeInputObservationVersion:     "identity/postgres",
			passwordChangeInputObservationVersion + 1: "identity/postgres",
		},
		nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: passwordChangeInputObservationVersion, schema: "identity",
			functions: []string{"guard_password_change_input_creation"}}},
	}), nil
}
