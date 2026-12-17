package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	scimpg "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const ssoProviderDeletionSCIMHistory = "identity_sso_provider_scim_settlement"
const ssoProviderDeletionSCIMConsumerHistoryName = "identity_sso_provider_scim_consumer"

// The native guard extends the validated authorization predecessor. Installing
// this schema does not select that consumer's runtime or acknowledge its work.
func ssoProviderDeletionSCIMConsumerHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: ssoProviderDeletionSCIMConsumerHistoryName, owners: map[migrations.Version]ModuleID{}}
	err := appendEnterpriseMigration(ctx, &history, "sso/postgres",
		ssopg.ProviderDeletionSCIMConsumerMigrationSource{Version: 11, ValidationVersion: 12},
		migrationGuard{version: 11, schema: "sso_providers", columns: []string{
			"provider_deletion_consumers.scim_acknowledgement", "provider_deletion_consumers.scim_ack_key_version"}})
	return history, err
}

// Call after the shared SCIM base/managed catalog and the validated SSO
// authorization consumer schema. Existing native histories keep their ledgers;
// no duplicate projection tables or alternative SQL are introduced here.
func (s StoreSet) ssoProviderDeletionSCIMMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features.ssoProviderDeletionSCIM == nil && s.state.features.ssoProviderDeletionSCIMOrganization == nil {
		return catalog, nil
	}
	var err error
	catalog, err = ensureSCIMProjectionHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == scimManagedHistory }) {
		projection := catalog[slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == scimProjectionHistory })].history
		full, err := (scimpg.ManagedConnectionsMigrationSource{Base: fixedMigrationSource(projection), Version: scimManagedVersion}).Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: scimManagedHistory, history: full[len(projection):],
			owners: map[migrations.Version]ModuleID{scimManagedVersion: "scim/postgres"},
			guards: []migrationGuard{{version: scimManagedVersion, schema: "scim", tables: []string{"managed_connections"}}}})
	}
	history := migrationHistory{namespace: ssoProviderDeletionSCIMHistory, owners: map[migrations.Version]ModuleID{}}
	for _, entry := range []struct {
		source migrations.Source
		guard  migrationGuard
	}{
		{scimpg.SSOProviderConnectionAdmissionFenceMigrationSource{Version: 1}, migrationGuard{version: 1, schema: "scim", functions: []string{"require_provider_admitting_connections"}}},
		{scimpg.SSOProviderConnectionSettlementMigrationSource{Version: 2}, migrationGuard{version: 2, schema: "scim", tables: []string{"sso_provider_connection_settlement"}}},
	} {
		if err := appendEnterpriseMigration(ctx, &history, "scim/postgres", entry.source, entry.guard); err != nil {
			return nil, err
		}
	}
	consumer, err := ssoProviderDeletionSCIMConsumerHistory(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, history, consumer), nil
}

func (s StoreSet) requireSSOProviderDeletionSCIMMigrations(ctx context.Context) error {
	check, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"scim/postgres", "sso/postgres"}})
	if err != nil {
		return err
	}
	if len(check.Statuses) != 2 {
		return identity.UnavailableError{}
	}
	for _, status := range check.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	return ctx.Err()
}
