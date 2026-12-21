package reference

import (
	"context"

	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func (s StoreSet) enterpriseOAuth2RoleSnapshotMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	selected := s.state.features.enterpriseOAuth2
	if selected == nil || !selected.roleSnapshotHistory {
		return catalog, nil
	}
	// The published issuer-only grant/source and provider trigger histories
	// remain shared. This independent forward suffix cannot rewrite either.
	history := migrationHistory{namespace: "identity_enterprise_oauth2_role_snapshot", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "organization/postgres",
		organizationpg.ProviderRoleSnapshotMigrationSource{Version: 1, ValidationVersion: 2}, migrationGuard{
			version: 1, schema: "organization", columns: []string{"provider_role_grants.evidence_kind", "provider_role_grants.snapshot_contract_id",
				"provider_role_grants.snapshot_policy_version", "provider_role_grants.snapshot_at"},
			constraints: []string{"provider_role_grants.organization_provider_role_evidence_shape"},
		}); err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}
