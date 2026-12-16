package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func ssoProviderDeletionAuthorizationConsumerHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: "identity_sso_provider_authorization_consumer", owners: map[migrations.Version]ModuleID{}}
	err := appendEnterpriseMigration(ctx, &history, "sso/postgres",
		ssopg.ProviderDeletionAuthorizationConsumerMigrationSource{Version: 9, ValidationVersion: 10},
		migrationGuard{version: 9, schema: "sso_providers", columns: []string{
			"provider_deletion_consumers.authorization_acknowledgement", "provider_deletion_consumers.authorization_ack_key_version",
			"provider_deletion_consumers.authorization_ack_batch_command_id",
		}})
	return history, err
}

func (s StoreSet) requireSSOProviderDeletionAuthorizationMigrations(ctx context.Context) error {
	check, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"organization/postgres", "sso/postgres"}})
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
	return nil
}
