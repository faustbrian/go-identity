package reference

import (
	"context"

	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func (s StoreSet) enterpriseOAuth2GrantRefreshMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	selected := s.state.features.enterpriseOAuth2
	if selected == nil || !selected.grantRefreshHistory && !selected.grantRevocationHistory {
		return catalog, nil
	}
	history := migrationHistory{namespace: "identity_enterprise_oauth2_grant_refresh", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "sso/postgres",
		ssopg.ProviderGrantFenceMigrationSource{Version: 1},
		migrationGuard{version: 1, schema: "sso_providers", tables: []string{"provider_grant_fences"}},
	); err != nil {
		return nil, err
	}
	// Fence v1 already belongs to this published physical history. Revocation
	// reuses that prefix; later refresh selection appends its original suffix.
	if selected.grantRefreshHistory {
		if err := appendEnterpriseMigration(ctx, &history, "sso/postgres",
			ssopg.ProviderGrantRefreshMigrationSource{Version: 2, ValidationVersion: 3, ReceiptVersion: 4},
			migrationGuard{version: 2, schema: "sso_providers",
				constraints: []string{"provider_login_token_sets.provider_login_token_sets_token_version_check"}, constraintValue: enterpriseOAuth2CallbackAction},
		); err != nil {
			return nil, err
		}
		history.guards = append(history.guards, migrationGuard{version: 4, schema: "sso_providers", tables: []string{"provider_grant_refresh_receipts"}})
	}
	return s.enterpriseOAuth2GrantRevocationMigrationCatalog(ctx, append(catalog, history))
}
