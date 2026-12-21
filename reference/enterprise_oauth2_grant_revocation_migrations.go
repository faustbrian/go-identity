package reference

import (
	"context"

	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func (s StoreSet) enterpriseOAuth2GrantRevocationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	selected := s.state.features.enterpriseOAuth2
	if selected == nil || !selected.grantRevocationHistory {
		return catalog, nil
	}
	history := migrationHistory{namespace: "identity_enterprise_oauth2_grant_revocation", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "sso/postgres",
		ssopg.ProviderGrantRevocationReceiptMigrationSource{Version: 1},
		migrationGuard{version: 1, schema: "sso_providers", tables: []string{"provider_grant_revocation_receipts"}},
	); err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}
