package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const ssoProviderDeletionConsumerHistory = "identity_sso_provider_deletion_consumers"

func ssoProviderDeletionAuditConsumerHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: ssoProviderDeletionConsumerHistory, owners: map[migrations.Version]ModuleID{}}
	// Each native guard supersedes the last. Select the session and cache
	// consumer table shapes that audit application builds on, not their
	// writers, cache-progress stores or live Valkey I/O.
	for _, step := range []struct {
		source migrations.Source
		guard  migrationGuard
	}{
		{ssopg.ProviderDeletionSessionConsumerMigrationSource{Version: 1, ValidationVersion: 2}, migrationGuard{
			version: 1, schema: "sso_providers", columns: []string{"provider_deletion_consumers.applied_command_id", "provider_deletion_consumers.session_ack_command_id"},
			functions: []string{"keep_provider_deletion_session_consumer"},
		}},
		{ssopg.ProviderDeletionSessionCacheConsumerMigrationSource{Version: 3, ValidationVersion: 4}, migrationGuard{
			version: 3, schema: "sso_providers", columns: []string{"provider_deletion_consumers.cache_acknowledgement", "provider_deletion_consumers.cache_ack_key_version"},
		}},
		{ssopg.ProviderDeletionAuditConsumerMigrationSource{Version: 5, ValidationVersion: 6}, migrationGuard{
			version: 5, schema: "sso_providers", columns: []string{"provider_deletion_consumers.audit_ack_command_id", "provider_deletion_consumers.audit_ack_digest"},
		}},
	} {
		if err := appendEnterpriseMigration(ctx, &history, "sso/postgres", step.source, step.guard); err != nil {
			return migrationHistory{}, err
		}
	}
	return history, nil
}

func (s StoreSet) requireSSOProviderDeletionAuditMigrations(ctx context.Context) error {
	project, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"audit/postgres", "sso/postgres"}})
	if err != nil {
		return err
	}
	if len(project.Statuses) != 2 {
		return identity.UnavailableError{}
	}
	for _, status := range project.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	return s.requireSSOProviderDeletionAuditStorage(ctx)
}

func (s StoreSet) requireSSOProviderDeletionAuditStorage(ctx context.Context) error {
	history, err := ssoProviderDeletionAuditConsumerHistory(ctx)
	if err != nil {
		return err
	}
	ok, err := readinessSchemaPresent(ctx, s.state, []migrationHistory{history, {
		guards: []migrationGuard{{schema: "audit", tables: []string{"sso_provider_deletion_acknowledgements"}}},
	}})
	if err != nil {
		return err
	}
	if !ok {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
