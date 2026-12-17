package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const ssoProviderDeletionFinalizationHistoryName = "identity_sso_provider_deletion_finalization"

func ssoProviderDeletionFinalizationHistory(ctx context.Context) (migrationHistory, error) {
	h := migrationHistory{namespace: ssoProviderDeletionFinalizationHistoryName, owners: map[migrations.Version]ModuleID{}}
	err := appendEnterpriseMigration(ctx, &h, "sso/postgres",
		ssopg.ProviderDeletionSettlementMigrationSource{Version: 19, ValidationVersion: 20},
		migrationGuard{version: 19, schema: "sso_providers",
			columns: []string{"provider_deletion_cascades.terminal_command_id", "provider_deletion_cascades.terminal_event_id",
				"provider_deletion_cascades.terminal_version", "provider_deletion_cascades.terminal_at"},
			functions:   []string{"keep_provider_deletion_settlement"},
			constraints: []string{"provider_deletion_cascades.provider_deletion_cascades_terminal_check"}},
	)
	return h, err
}

func (s StoreSet) ssoProviderDeletionFinalizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.ssoDeletionFinalizationHistory {
		return catalog, nil
	}
	// In selection mode composition requires all real proof owners. In
	// retained-history mode require their storage, not the finalization port.
	// Add the terminal shape only after the actual proof histories.
	for _, name := range []string{
		ssoProviderDeletionAdmissionHistory, ssoProviderDeletionConsumerHistory,
		ssoProviderDeletionSessionCacheHistory, ssoProviderDeletionSCIMConsumerHistoryName,
		ssoProviderDeletionAuthorizationCacheHistory, "identity_sso_provider_sso_consumer",
	} {
		if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == name }) {
			return nil, identity.InvalidInputError{Field: "reference_sso_provider_deletion_finalization_history"}
		}
	}
	history, err := ssoProviderDeletionFinalizationHistory(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}

func (s StoreSet) requireSSOProviderDeletionFinalizationMigrations(ctx context.Context) error {
	check, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"sso/postgres"}})
	if err != nil {
		return err
	}
	if len(check.Statuses) != 1 || check.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	return s.requireSSOProviderDeletionFinalizationStorage(ctx)
}

func (s StoreSet) requireSSOProviderDeletionFinalizationStorage(ctx context.Context) error {
	history, err := ssoProviderDeletionFinalizationHistory(ctx)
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
	// A recorded expansion is not the validated terminal schema. Require the
	// original restriction to have been replaced and both native guards active.
	err = s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid=pg_catalog.to_regclass('sso_providers.provider_deletion_cascades')
 AND conname='provider_deletion_cascades_terminal_check' AND contype='c' AND convalidated)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid=pg_catalog.to_regclass('sso_providers.provider_deletion_cascades')
 AND conname='provider_deletion_cascades_state_check')
 AND (SELECT count(*) FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 WHERE t.tgrelid=pg_catalog.to_regclass('sso_providers.provider_deletion_cascades')
 AND t.tgname IN ('provider_deletion_cascades_settlement_guard', 'provider_deletion_cascades_no_truncate')
 AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal
 AND n.nspname='sso_providers' AND p.proname='keep_provider_deletion_settlement')=2`).Scan(&present)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
