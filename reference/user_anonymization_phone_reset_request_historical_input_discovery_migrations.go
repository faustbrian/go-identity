package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationNamespace
// is the native forward-only historical range index ledger.
const UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationNamespace = "identity_phone_reset_historical_discovery"

const phoneResetHistoricalDiscoveryIndexVersion = 5306

// UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationSource
// selects the one native concurrent index. Apply the Reference migration plan
// and native phone-reset cutoff and retirement histories first. Run this
// source with its own native ledger; index creation does not inspect, attribute
// or retire input through the Password owner.
func (s StoreSet) UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationSource(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_phone_historical_input_discovery_migrations"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || !f.userAnonymization.phoneResetHistoricalDiscoveryHistory {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range catalog {
		if h.namespace == UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationNamespace {
			return fixedMigrationSource(slices.Clone(h.history)), nil
		}
	}
	return nil, identity.UnavailableError{}
}

func appendPhoneResetHistoricalInputDiscoveryHistory(ctx context.Context, catalog []migrationHistory, history []migrations.Migration) ([]migrationHistory, error) {
	steps, err := (kernel.UserAnonymizePhoneResetRequestHistoricalInputSelectionMigrationSource{
		Base: fixedMigrationSource(history), Version: phoneResetHistoricalDiscoveryIndexVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace:  UserAnonymizationPhoneResetRequestHistoricalInputDiscoveryMigrationNamespace,
		history:    []migrations.Migration{steps[len(steps)-1]},
		owners:     map[migrations.Version]ModuleID{phoneResetHistoricalDiscoveryIndexVersion: "identity/postgres"},
		nativeOnly: true, nativeAfterReference: true,
	}), nil
}
