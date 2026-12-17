package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const ssoProviderDeletionSCIMOrganizationInventoryHistory = "identity_sso_provider_directory_inventory"

// SSOProviderDeletionSCIMOrganizationIndexNamespace owns the two native
// concurrent inventory indexes, applied after the transactional Reference plan.
const SSOProviderDeletionSCIMOrganizationIndexNamespace = "identity_sso_provider_directory_inventory_idx"

func ssoProviderDeletionSCIMOrganizationInventoryHistories(ctx context.Context) (migrationHistory, migrationHistory, error) {
	const owner ModuleID = "organization/postgres"
	steps, err := (organizationpg.SSOProviderDirectoryInventoryMigrationSource{
		MembershipGuardVersion: 1, TeamGuardVersion: 2, MembershipIndexVersion: 3, TeamIndexVersion: 4,
	}).Load(ctx)
	if err != nil {
		return migrationHistory{}, migrationHistory{}, err
	}
	core := migrationHistory{namespace: ssoProviderDeletionSCIMOrganizationInventoryHistory, history: steps[:2:2],
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner},
		guards: []migrationGuard{{version: 1, schema: "organization", functions: []string{"guard_directory_provider_inventory"}}}}
	index := migrationHistory{namespace: SSOProviderDeletionSCIMOrganizationIndexNamespace, history: steps[2:],
		owners: map[migrations.Version]ModuleID{3: owner, 4: owner}, nativeOnly: true, nativeAfterReference: true,
		guards: []migrationGuard{
			{version: 3, schema: "organization", tables: []string{"organization_directory_membership_provider_inventory"}},
			{version: 4, schema: "organization", tables: []string{"organization_directory_team_provider_inventory"}},
		}}
	return core, index, nil
}

// The parent catalog must first install the shared SCIM managed-connection,
// organization/provider deletion and validated SCIM consumer prerequisites.
// Installing those schemas does not select their runtime consumers.
func (s StoreSet) ssoProviderDeletionSCIMOrganizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features.ssoProviderDeletionSCIMOrganization == nil {
		return catalog, nil
	}
	// Inventory retains team provenance even when public team operations are
	// disabled. Reuse the canonical schema history, not that runtime selection.
	teams, err := organizationTeamMigrationHistory(ctx, true)
	if err != nil {
		return nil, err
	}
	teamIndex := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == teams.namespace })
	if teamIndex < 0 {
		catalog = append(catalog, teams)
	} else {
		catalog[teamIndex] = teams
	}
	catalog, err = ensureDirectoryMembershipHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == directoryTeamGrantHistory }) {
		history := migrationHistory{namespace: directoryTeamGrantHistory, owners: map[migrations.Version]ModuleID{}}
		if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.DirectoryTeamGrantMigrationSource{Version: 1},
			migrationGuard{version: 1, schema: "organization", tables: []string{"directory_team_grants"}}); err != nil {
			return nil, err
		}
		catalog = append(catalog, history)
	}
	core, index, err := ssoProviderDeletionSCIMOrganizationInventoryHistories(ctx)
	if err != nil {
		return nil, err
	}
	consumer, err := ssoProviderDeletionSCIMOrganizationConsumerHistory(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, core, index, consumer), nil
}

func ssoProviderDeletionSCIMOrganizationConsumerHistory(ctx context.Context) (migrationHistory, error) {
	consumer := migrationHistory{namespace: "identity_sso_provider_scim_org_consumer", owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &consumer, "sso/postgres",
		ssopg.ProviderDeletionSCIMOrganizationConsumerMigrationSource{Version: 13, ValidationVersion: 14},
		migrationGuard{version: 13, schema: "sso_providers", constraints: []string{
			"provider_deletion_consumers.provider_deletion_consumers_scim_organization_application_check",
			"provider_deletion_consumers.provider_deletion_consumers_authorization_application_check",
		}, constraintValue: "scim/organization"}); err != nil {
		return migrationHistory{}, err
	}
	consumer.guards = append(consumer.guards, migrationGuard{version: 14, schema: "sso_providers",
		constraints: []string{"provider_deletion_consumers.provider_deletion_consumers_authorization_application_check"}, constraintValue: "scim/organization"})
	return consumer, nil
}

// SSOProviderDeletionSCIMOrganizationIndexMigrations supplies native concurrent
// indexes without executing them. Use the exported namespace and native runner
// after the Reference plan and before initializing this consumer.
func (s StoreSet) SSOProviderDeletionSCIMOrganizationIndexMigrations(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_sso_provider_deletion_scim_organization_index"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || !f.composed || f.ssoProviderDeletionSCIMOrganization == nil {
		return nil, identity.UnavailableError{}
	}
	_, index, err := ssoProviderDeletionSCIMOrganizationInventoryHistories(ctx)
	if err != nil {
		return nil, err
	}
	return fixedMigrationSource(slices.Clone(index.history)), nil
}

func (s StoreSet) requireSSOProviderDeletionSCIMOrganizationMigrations(ctx context.Context) error {
	check, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"organization/postgres", "scim/postgres", "sso/postgres"}})
	if err != nil {
		return err
	}
	if len(check.Statuses) != 3 {
		return identity.UnavailableError{}
	}
	for _, status := range check.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	return ctx.Err()
}
