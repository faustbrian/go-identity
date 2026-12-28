package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const directoryMembershipHistory = "identity_organization_directory_membership"
const directoryTeamGrantHistory = "identity_organization_directory_grants"
const directoryTeamRoleHistory = "identity_organization_directory_roles"
const directoryMemberInventoryHistory = "identity_organization_directory_member_source"
const directorySyncGenerationHistory = "identity_sso_directory_sync"

func (s StoreSet) directorySyncMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil {
		return catalog, nil
	}
	phase, profile := f.directoryProviderSourceSchema(), f.directorySync
	if profile == nil && !phase.valid() {
		return catalog, nil
	}
	catalog, err := organizationCredentialAuthorityMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if phase.valid() {
		catalog, err = directoryRoleInventorySourceCatalog(ctx, catalog, phase)
		if err != nil {
			return nil, err
		}
	}
	adoption := f.directoryProviderSourceAdoptionSchema
	if !adoption.valid() && f.ssoProviderDeletion != nil {
		adoption = DirectoryRoleInventoryValidate
	}
	if adoption.valid() {
		// Adoption requires the published deletion-aware projector, not just
		// the ordinary role-source trigger. Install its owner history after
		// the organization source and canonical provider prerequisites.
		history, err := directoryProviderAdoptionMigrationHistory(ctx, adoption)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, history)
	}
	if profile == nil {
		return catalog, nil
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc" }) {
		providers, err := enterpriseProviderMigrationHistory(ctx, false, false)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, providers)
	}
	// Apply the native empty generation table after its provider registry.
	// Keeping a separate history preserves the provider and sign-in prefixes.
	generation := migrationHistory{namespace: directorySyncGenerationHistory, owners: map[migrations.Version]ModuleID{}}
	err = appendEnterpriseMigration(ctx, &generation, "sso/postgres", ssopg.DirectorySyncGenerationMigrationSource{Version: 1},
		migrationGuard{version: 1, schema: "sso_providers", tables: []string{"directory_sync_generations"}})
	if err != nil {
		return nil, err
	}
	mixed := profile.mixedSource()
	if mixed != nil && mixed.custodyHistory {
		err = appendEnterpriseMigration(ctx, &generation, "sso/postgres", ssopg.DirectorySyncMixedCustodyMigrationSource{Version: 2},
			migrationGuard{version: 2, schema: "sso_providers",
				columns:   []string{"directory_sync_generations.pending_original"},
				functions: []string{"guard_directory_sync_pending_original"}})
		if err != nil {
			return nil, err
		}
	}
	if mixed != nil && mixed.sourcePassHistory {
		err = appendEnterpriseMigration(ctx, &generation, "sso/postgres", ssopg.DirectorySyncSourcePassFrontierMigrationSource{Version: 3},
			migrationGuard{version: 3, schema: "sso_providers",
				columns: []string{
					"directory_sync_generations.source_pass_phase", "directory_sync_generations.source_pass_epoch",
					"directory_sync_generations.source_pass_pending_page", "directory_sync_generations.source_pass_prepared_original",
				},
				functions: []string{"guard_directory_source_pass_frontier"},
				constraints: []string{
					"directory_sync_generations.sso_directory_source_pass_frontier_shape",
					"directory_sync_generations.sso_directory_source_pass_pending_page_shape",
					"directory_sync_generations.sso_directory_source_pass_prepared_shape",
				}})
		if err != nil {
			return nil, err
		}
	}
	if mixed != nil && mixed.withdrawalSchema != 0 {
		err = appendDirectorySourcePassGroupWithdrawal(ctx, &generation, mixed.withdrawalSchema)
		if err != nil {
			return nil, err
		}
	}
	catalog = append(catalog, generation)
	if f.organization != nil && f.organization.deletion != nil && f.organization.deletion.scimCascade != nil {
		history, err := organizationDeletionSCIMAcknowledgementMigrationHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, history)
	}
	if profile.groups == nil && profile.users == nil {
		return catalog, nil
	}
	selected := directorySyncSourceMigrations{users: profile.users != nil}
	if groups := profile.groups; groups != nil {
		selected.groups, selected.roles, selected.mixed = true, groups.roles != nil, groups.mixed != nil
		selected.memberInventory = profile.memberInventorySchema.valid()
	}
	return directorySyncSourceMigrationCatalog(ctx, catalog, selected)
}

func appendDirectorySourcePassGroupWithdrawal(ctx context.Context, history *migrationHistory, phase DirectorySourcePassGroupWithdrawalSchema) error {
	const expansion, validation migrations.Version = 4, 5
	native, err := (ssopg.DirectorySyncSourcePassGroupWithdrawalMigrationSource{Version: expansion, ValidationVersion: validation}).Load(ctx)
	if err != nil {
		return err
	}
	selected := native[:1]
	if phase == DirectorySourcePassGroupWithdrawalValidate {
		history.activationBoundary = validation
		selected = native
	}
	return appendEnterpriseMigration(ctx, history, "sso/postgres", fixedMigrationSource(selected), migrationGuard{
		version: expansion, schema: "sso_providers",
		constraints:     []string{"directory_sync_generations.sso_directory_source_pass_frontier_shape"},
		constraintValue: "retained-groups-start",
	})
}

func (s StoreSet) requireDirectorySourcePassGroupWithdrawalSchema(ctx context.Context) error {
	mixed := s.state.features.directorySync.mixedSource()
	if mixed == nil || mixed.withdrawalSchema == 0 {
		return nil
	}
	if mixed.withdrawalSchema != DirectorySourcePassGroupWithdrawalValidate {
		return identity.UnavailableError{}
	}
	var validated bool
	if err := s.state.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint
 WHERE conrelid=to_regclass('sso_providers.directory_sync_generations') AND contype='c' AND convalidated
 AND conname='sso_directory_source_pass_frontier_shape'
 AND position('retained-groups-start' IN pg_catalog.pg_get_constraintdef(oid))>0)`).Scan(&validated); err != nil {
		return checkFailure(ctx, err)
	}
	if !validated {
		return identity.UnavailableError{}
	}
	return nil
}

type directorySyncSourceMigrations struct{ groups, users, roles, mixed, memberInventory bool }

func directorySyncSourceMigrationCatalog(ctx context.Context, catalog []migrationHistory, selected directorySyncSourceMigrations) ([]migrationHistory, error) {
	if len(catalog) == 0 || catalog[0].namespace != "" {
		return nil, identity.InvalidInputError{Field: "reference_catalog"}
	}
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == canonicalRequestHistory }) {
		requests, err := canonicalRequestMigrationHistory(ctx, catalog[0].history)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, requests)
	}
	catalog, err := ensureSCIMProjectionHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if selected.groups {
		grants := migrationHistory{namespace: directoryTeamGrantHistory, owners: map[migrations.Version]ModuleID{}}
		err := appendEnterpriseMigration(ctx, &grants, "organization/postgres", organizationpg.DirectoryTeamGrantMigrationSource{Version: 1},
			migrationGuard{version: 1, schema: "organization", tables: []string{"directory_team_grants"}})
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, grants)
		if selected.memberInventory {
			member := migrationHistory{namespace: directoryMemberInventoryHistory, owners: map[migrations.Version]ModuleID{}}
			err := appendEnterpriseMigration(ctx, &member, "organization/postgres", organizationpg.DirectoryTeamMemberMigrationSource{Version: 1},
				migrationGuard{version: 1, schema: "organization", tables: []string{"directory_team_member_sources"}})
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, member)
		}
		if selected.roles || selected.memberInventory {
			// The retained-member reader excludes role-backed parents by
			// joining this table. It needs storage, not role execution.
			roles := migrationHistory{namespace: directoryTeamRoleHistory, owners: map[migrations.Version]ModuleID{}}
			err := appendEnterpriseMigration(ctx, &roles, "organization/postgres", organizationpg.DirectoryTeamRoleMigrationSource{Version: 1},
				migrationGuard{version: 1, schema: "organization", tables: []string{"directory_team_role_grants"}})
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, roles)
		}
	}
	if selected.users || selected.mixed {
		catalog, err = ensureDirectoryMembershipHistory(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if selected.mixed {
		return ensureDirectorySuccessorHistory(ctx, catalog, selected.roles)
	}
	return catalog, nil
}

func ensureDirectorySuccessorHistory(ctx context.Context, catalog []migrationHistory, roles bool) ([]migrationHistory, error) {
	const successorNamespace = "identity_organization_directory_successor"
	const roleNamespace = "identity_organization_directory_role_successor"
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == successorNamespace }) {
		successor := migrationHistory{namespace: successorNamespace, owners: map[migrations.Version]ModuleID{}}
		err := appendEnterpriseMigration(ctx, &successor, "organization/postgres", organizationpg.DirectoryMembershipSuccessorMigrationSource{Version: 1},
			migrationGuard{version: 1, schema: "organization", columns: []string{
				"command_effects.directory_org_before", "command_effects.directory_org_after", "command_effects.directory_credential_version",
			}})
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, successor)
	}
	if roles && !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == roleNamespace }) {
		roleSuccessor := migrationHistory{namespace: roleNamespace, owners: map[migrations.Version]ModuleID{}}
		err := appendEnterpriseMigration(ctx, &roleSuccessor, "organization/postgres", organizationpg.DirectoryTeamRoleSuccessorMigrationSource{Version: 1},
			migrationGuard{version: 1, schema: "organization", constraints: []string{"command_effects.organization_directory_successor_scope"}})
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, roleSuccessor)
	}
	return catalog, nil
}

// Directory synchronization and managed SCIM User deletion share the same
// organization-owned migration and readiness guard.
func ensureDirectoryMembershipHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == directoryMembershipHistory }) {
		return catalog, nil
	}
	history := migrationHistory{namespace: directoryMembershipHistory, owners: map[migrations.Version]ModuleID{}}
	err := appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.DirectoryMembershipMigrationSource{Version: 1},
		migrationGuard{version: 1, schema: "organization", tables: []string{"directory_membership_grants"}})
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}

// organizationDeletionSCIMAcknowledgementHistory is the SSO storage the
// organization deletion SCIM cascade's acknowledgement needs, after the
// directory sync generations: the source retirement proofs and the absent
// source proofs with their guards.
const organizationDeletionSCIMAcknowledgementHistory = "identity_sso_organization_deletion_scim"

func organizationDeletionSCIMAcknowledgementMigrationHistory(ctx context.Context) (migrationHistory, error) {
	history := migrationHistory{namespace: organizationDeletionSCIMAcknowledgementHistory, owners: map[migrations.Version]ModuleID{}}
	if err := appendEnterpriseMigration(ctx, &history, "sso/postgres", ssopg.DirectorySyncSourceRetirementMigrationSource{Version: 1},
		migrationGuard{version: 1, schema: "sso_providers", tables: []string{"directory_sync_source_retirements"},
			functions: []string{"require_directory_sync_source_not_retired"}}); err != nil {
		return migrationHistory{}, err
	}
	if err := appendEnterpriseMigration(ctx, &history, "sso/postgres", ssopg.OrganizationDeletionSCIMAcknowledgementMigrationSource{Version: 2},
		migrationGuard{version: 2, schema: "sso_providers", tables: []string{"directory_sync_absent_source_acknowledgements"},
			functions: []string{"directory_source_lock_key", "require_directory_source_not_absent"}}); err != nil {
		return migrationHistory{}, err
	}
	return history, nil
}
