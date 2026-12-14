package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const ssoProviderDeletionOrganizationHistory = "identity_sso_provider_organization_retirement"

// SSOProviderDeletionOrganizationIndexNamespace tracks the exact native
// concurrent index installed after the transactional Reference plan.
const SSOProviderDeletionOrganizationIndexNamespace = "identity_sso_provider_org_retirement_idx"

func ssoProviderDeletionOrganizationHistories(ctx context.Context) (migrationHistory, migrationHistory, error) {
	const owner ModuleID = "organization/postgres"
	var empty migrationHistory
	steps, err := (organizationpg.SSOProviderDeletionRoleRetirementMigrationSource{Version: 1, ValidationVersion: 2, IndexVersion: 3}).Load(ctx)
	if err != nil {
		return empty, empty, err
	}
	core := migrationHistory{
		namespace: ssoProviderDeletionOrganizationHistory, history: steps[:2:2],
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
		guards: []migrationGuard{{version: 1, schema: "organization", tables: []string{"provider_role_retirements"},
			columns: []string{"provider_role_grants.retired_deletion_cascade_id"}}},
	}
	if err := appendEnterpriseMigration(ctx, &core, owner, organizationpg.SSOProviderDeletionRoleRetirementReceiptMigrationSource{Version: 4},
		migrationGuard{version: 4, schema: "organization", tables: []string{"provider_role_retirement_receipts"}}); err != nil {
		return empty, empty, err
	}
	// The receipt only depends on the checkpoint table. Leave the concurrent
	// inventory index to the native runner instead of changing its SQL or mode.
	index := migrationHistory{
		namespace: SSOProviderDeletionOrganizationIndexNamespace, history: steps[2:],
		owners: map[migrations.Version]ModuleID{3: owner}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{{version: 3, schema: "organization", tables: []string{"organization_provider_role_retirement_inventory"}}},
	}
	return core, index, nil
}

func ssoProviderDeletionOrganizationConsumerHistory(ctx context.Context) (migrationHistory, error) {
	// Keep the audit-only ledger unchanged when organization runtime is later
	// disabled. The native schema itself remains installed.
	history := migrationHistory{namespace: "identity_sso_provider_organization_consumer", owners: map[migrations.Version]ModuleID{}}
	err := appendEnterpriseMigration(ctx, &history, "sso/postgres",
		ssopg.ProviderDeletionOrganizationConsumerMigrationSource{Version: 7, ValidationVersion: 8},
		migrationGuard{version: 7, schema: "sso_providers", columns: []string{
			"provider_deletion_consumers.organization_acknowledgement", "provider_deletion_consumers.organization_ack_key_version",
			"provider_deletion_consumers.organization_ack_batch_command_id",
		}})
	return history, err
}

// SSOProviderDeletionOrganizationIndexMigrations supplies the selected native
// concurrent index without executing it. After applying the Reference plan,
// use this source and SSOProviderDeletionOrganizationIndexNamespace with the
// native migrations runner before initializing retirement.
func (s StoreSet) SSOProviderDeletionOrganizationIndexMigrations(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_sso_provider_deletion_organization_index"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || !f.composed || f.ssoProviderDeletionOrganization == nil {
		return nil, identity.UnavailableError{}
	}
	_, index, err := ssoProviderDeletionOrganizationHistories(ctx)
	if err != nil {
		return nil, err
	}
	return fixedMigrationSource(slices.Clone(index.history)), nil
}

func (s StoreSet) requireSSOProviderDeletionOrganizationMigrations(ctx context.Context) error {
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
	return s.requireSSOProviderDeletionOrganizationIndex(ctx)
}

const ssoProviderDeletionOrganizationIndexReadySQL = `SELECT EXISTS(
 SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indexrelid=pg_catalog.to_regclass('organization.organization_provider_role_retirement_inventory')
 AND i.indrelid=pg_catalog.to_regclass('organization.provider_role_grants')
 AND i.indisvalid AND i.indisready AND i.indislive)`

func (s StoreSet) requireSSOProviderDeletionOrganizationIndex(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, ssoProviderDeletionOrganizationIndexReadySQL).Scan(&ready); err != nil {
		return err
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}
