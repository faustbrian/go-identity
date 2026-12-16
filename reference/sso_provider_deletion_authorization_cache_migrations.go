package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const ssoProviderDeletionAuthorizationCacheHistory = "identity_sso_provider_auth_cache_consumer"

func ssoProviderDeletionAuthorizationCacheConsumerHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: ssoProviderDeletionAuthorizationCacheHistory, owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "sso/postgres",
		ssopg.ProviderDeletionAuthorizationCacheConsumerMigrationSource{Version: 17, ValidationVersion: 18},
		migrationGuard{version: 17, schema: "sso_providers", columns: []string{
			"provider_deletion_consumers.authorization_cache_acknowledgement", "provider_deletion_consumers.authorization_cache_ack_key_version",
			"provider_deletion_consumers.authorization_cache_projection_digest", "provider_deletion_consumers.authorization_cache_source_command_id",
			"provider_deletion_consumers.authorization_cache_epoch",
		}}); err != nil {
		return migrationHistory{}, err
	}
	history.guards = append(history.guards, migrationGuard{version: 18, schema: "sso_providers",
		constraints: []string{"provider_deletion_consumers.provider_deletion_consumers_authorization_application_check"}, constraintValue: "authorization/valkey"})
	return history, nil
}

func ssoProviderDeletionSSOConsumerHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: "identity_sso_provider_sso_consumer", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "sso/postgres",
		ssopg.ProviderDeletionSSOConsumerMigrationSource{Version: 15, ValidationVersion: 16},
		migrationGuard{version: 15, schema: "sso_providers", columns: []string{
			"provider_deletion_consumers.sso_acknowledgement", "provider_deletion_consumers.sso_ack_key_version", "provider_deletion_consumers.sso_ack_retirement_command_id",
		}}); err != nil {
		return migrationHistory{}, err
	}
	return history, nil
}

func (s StoreSet) ssoProviderDeletionAuthorizationCacheMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.ssoDeletionAuthorizationCacheHistory {
		return catalog, nil
	}
	// These are schema predecessors only. Selecting their proof columns must
	// not enable SCIM settlement, SSO retirement, or another acknowledgement.
	for _, source := range []func(context.Context) (migrationHistory, error){
		ssoProviderDeletionSCIMConsumerHistory, ssoProviderDeletionSCIMOrganizationConsumerHistory,
		ssoProviderDeletionSSOConsumerHistory, ssoProviderDeletionAuthorizationCacheConsumerHistory,
	} {
		history, err := source(ctx)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == history.namespace }) {
			catalog = append(catalog, history)
		}
	}
	return catalog, nil
}

func (s StoreSet) requireSSOProviderDeletionAuthorizationCacheMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"organization/postgres", "sso/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 2 {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	history, err := ssoProviderDeletionAuthorizationCacheConsumerHistory(ctx)
	if err != nil {
		return err
	}
	present, err := readinessSchemaPresent(ctx, s.state, []migrationHistory{history})
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	guard := history.guards[len(history.guards)-1]
	present, err = guard.exists(ctx, s.state)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
