package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const ssoProviderDeletionSessionCacheHistory = "identity_sso_provider_deletion_session_cache"

func ssoProviderDeletionSessionCacheMigrationHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: ssoProviderDeletionSessionCacheHistory, owners: map[migrations.Version]ModuleID{}}
	err := appendEnterpriseMigration(ctx, &history, "sso/postgres",
		ssopg.ProviderDeletionSessionCacheProgressMigrationSource{Version: 1}, migrationGuard{
			version: 1, schema: "sso_providers", tables: []string{"provider_deletion_session_cache_progress"},
			functions: []string{"keep_provider_deletion_session_cache_progress"},
		})
	return history, err
}

func (s StoreSet) ssoProviderDeletionSessionCacheMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.ssoDeletionCacheHistory {
		return catalog, nil
	}
	// Source/session and consumer histories precede this history. The existing
	// consumer catalog already installs both cache acknowledgement phases, then
	// the audit successor guard; never install a second copy or select audit.
	history, err := ssoProviderDeletionSessionCacheMigrationHistory(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}

func (s StoreSet) requireSSOProviderDeletionSessionCacheMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"sso/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	history, err := ssoProviderDeletionSessionCacheMigrationHistory(ctx)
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
	return ctx.Err()
}
