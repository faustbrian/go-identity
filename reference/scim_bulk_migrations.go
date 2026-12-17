package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

const (
	scimProjectionHistory          = "identity_scim_directory_groups"
	scimBulkHistory                = "identity_scim_bulk"
	scimManagedHistory             = "identity_scim_managed_connections"
	scimManagedVersion             = migrations.Version(11)
	scimConnectionDeletionHistory  = "identity_scim_connection_deletion"
	scimConnectionReconcileHistory = "identity_scim_connection_reconcile_results"
	scimConnectionReconcileVersion = migrations.Version(1)
	scimBulkAliasHistory           = "identity_scim_bulk_requests"
	scimBulkAliasVersion           = migrations.Version(2454)
	scimBulkAliasGuard             = "request_key_aliases.request_key_aliases_scim_bulk_method"
	scimSAMLPredecessor            = "request_key_aliases.request_key_aliases_saml_start_method"
)

func (s StoreSet) managedSCIMReadMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.httpManagedSCIMRead == nil && f.httpManagedSCIMCreate == nil && f.httpManagedSCIMUsers == nil && f.httpManagedSCIMConnectionReconcile == nil && f.scimDeletionHistory == 0 {
		return catalog, nil
	}
	if f.httpManagedSCIMCreate != nil || f.httpManagedSCIMUsers != nil || f.httpManagedSCIMConnectionReconcile != nil || f.scimDeletionHistory != 0 {
		// Managed bearer custody checks the organization's credential epoch
		// even when Bulk or another credential owner is not selected.
		var err error
		catalog, err = organizationCredentialAuthorityMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if f.httpManagedSCIMConnectionReconcile != nil || f.httpManagedSCIMUsers != nil && (f.httpManagedSCIMUsers.deleteUser || f.httpManagedSCIMUsers.patchUser || f.httpManagedSCIMUsers.replaceUser) {
		// Managed User DELETE and explicit deactivation through PATCH or PUT
		// apply the selected connection's directory-membership policy. Dry-run
		// reconciliation reads the same native attribution without applying it.
		var err error
		catalog, err = ensureDirectoryMembershipHistory(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if f.httpManagedSCIMUsers != nil && f.httpManagedSCIMUsers.deleteGroup {
		if len(catalog) == 0 || catalog[0].namespace != "" {
			return nil, identity.InvalidInputError{Field: "reference_catalog"}
		}
		// Native Group DELETE checks canonical aliases even when the original
		// delete had no alias, so standalone selection needs the shared history.
		if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == canonicalRequestHistory }) {
			requests, err := canonicalRequestMigrationHistory(ctx, catalog[0].history)
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, requests)
		}
	}
	catalog, err := ensureSCIMProjectionHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	projection := catalog[slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == scimProjectionHistory })].history
	full, err := (scimpg.ManagedConnectionsMigrationSource{Base: fixedMigrationSource(projection), Version: scimManagedVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	catalog = append(catalog, migrationHistory{
		namespace: scimManagedHistory,
		history:   full[len(projection):],
		owners:    map[migrations.Version]ModuleID{scimManagedVersion: "scim/postgres"},
		guards:    []migrationGuard{{version: scimManagedVersion, schema: "scim", tables: []string{"managed_connections"}}},
	})
	if f.httpManagedSCIMConnectionReconcile != nil {
		catalog, err = appendManagedSCIMConnectionReconcileHistory(ctx, catalog)
		if err != nil {
			return nil, err
		}
		if f.httpManagedSCIMConnectionReconcile.membershipWithdrawal {
			catalog, err = appendManagedSCIMReconcileWithdrawalHistory(ctx, catalog)
			if err != nil {
				return nil, err
			}
		}
	}
	if f.scimDeletionHistory == 0 && (f.httpManagedSCIMCreate == nil || f.httpManagedSCIMCreate.deletion == nil) {
		return catalog, nil
	}
	return appendManagedSCIMConnectionDeletionHistory(ctx, catalog)
}

func appendManagedSCIMConnectionReconcileHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == scimConnectionReconcileHistory }) {
		return catalog, nil
	}
	// This native forward-only suffix retains one immutable result under the
	// existing command owner. Existing common histories keep their exact bytes.
	history := migrationHistory{namespace: scimConnectionReconcileHistory, owners: map[migrations.Version]ModuleID{}}
	err := appendEnterpriseMigration(ctx, &history, "scim/postgres", scimpg.ManagedConnectionReconcileResultMigrationSource{Version: scimConnectionReconcileVersion}, migrationGuard{
		version: scimConnectionReconcileVersion, schema: "scim", tables: []string{"connection_reconcile_results"},
		functions: []string{"keep_connection_reconcile_results"},
	})
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}

func appendManagedSCIMReconcileWithdrawalHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	// The native Organization migration requires the complete existing successor
	// prefix through managed PATCH. Retain each owner's original source and
	// namespace so later Bulk/SSO selection cannot reinstall a narrower check.
	if !slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_org_managed_scim_bulk_successor" }) {
		var err error
		catalog, err = appendManagedSCIMBulkUserDeleteHistory(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	for _, suffix := range []struct {
		namespace string
		source    migrations.Source
		operation string
	}{
		{"identity_org_managed_scim_replace_successor", organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 1}, "identity.scim.user-replace"},
		{"identity_org_managed_scim_patch_successor", organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 1}, "identity.scim.user-patch"},
		{"identity_org_managed_scim_reconcile_withdrawal", organizationpg.ManagedSCIMReconcileWithdrawalEffectMigrationSource{Version: 1}, "identity.scim.connection-reconcile.withdraw-membership"},
	} {
		if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == suffix.namespace }) {
			continue
		}
		history := migrationHistory{namespace: suffix.namespace, owners: map[migrations.Version]ModuleID{}}
		if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", suffix.source, migrationGuard{
			version: 1, schema: "organization", constraints: []string{"command_effects.organization_directory_successor_scope"},
			constraintValue: suffix.operation,
		}); err != nil {
			return nil, err
		}
		catalog = append(catalog, history)
	}
	return catalog, nil
}

func appendManagedSCIMConnectionDeletionHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	// The separate namespace leaves installed managed and projection histories
	// unchanged. The four native steps must be applied before publishing the
	// route; rollback of application code does not drop retained denial state.
	history := migrationHistory{namespace: scimConnectionDeletionHistory, owners: map[migrations.Version]ModuleID{}}
	base := scimpg.ManagedConnectionDeletionMigrationSource{Version: 1, StateVersion: 2, ValidationVersion: 3}
	if err := appendEnterpriseMigration(ctx, &history, "scim/postgres", base, migrationGuard{
		version: 1, schema: "scim", tables: []string{"connection_delete_cascades"},
	}); err != nil {
		return nil, err
	}
	history.guards = append(history.guards, migrationGuard{
		version: 2, schema: "scim", constraints: []string{"connections.connections_deletion_state_check"},
	})
	// The hold step alters nullability without adding a catalog object. The
	// native migration ledger and checksum retain its exact compatibility.
	hold, err := (scimpg.ManagedConnectionDeletionHoldMigrationSource{Version: 4}).Load(ctx)
	if err != nil {
		return nil, err
	}
	for _, step := range hold {
		history.owners[step.Version()] = "scim/postgres"
	}
	history.history = append(history.history, hold...)
	return append(catalog, history), nil
}

// Bulk and directory synchronization consume the same installed native
// connection/projection history. Neither owns a second copy of its prefix.
func ensureSCIMProjectionHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == scimProjectionHistory }) {
		return catalog, nil
	}
	history := migrationHistory{namespace: scimProjectionHistory, owners: map[migrations.Version]ModuleID{}}
	base := scimpg.MigrationSource{Version: 1}
	users := scimpg.UsersMigrationSource{Base: base, Version: 2}
	groups := scimpg.GroupsMigrationSource{Base: users, Version: 3}
	if err := appendEnterpriseMigration(ctx, &history, "scim/postgres", groups,
		migrationGuard{version: 1, schema: "scim", tables: []string{"connections", "users"}}); err != nil {
		return nil, err
	}
	history.guards = append(history.guards,
		migrationGuard{version: 2, schema: "scim", columns: []string{"users.generation", "users.deleted_at"}},
		migrationGuard{version: 3, schema: "scim", tables: []string{"groups"}})
	return append(catalog, history), nil
}

func (s StoreSet) scimBulkMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.scimBulk == nil && (f.httpManagedSCIMUsers == nil || f.httpManagedSCIMUsers.bulk == nil) && f.scimDeletionHistory == 0 {
		return catalog, nil
	}
	if len(catalog) == 0 || catalog[0].namespace != "" {
		return nil, identity.InvalidInputError{Field: "reference_catalog"}
	}
	catalog, err := organizationCredentialAuthorityMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if users := f.httpManagedSCIMUsers; users != nil && users.bulk != nil && (users.bulk.policy.UserDelete || users.bulk.users.Replace || users.bulk.users.Patch) {
		catalog, err = appendManagedSCIMBulkUserDeleteHistory(ctx, catalog)
		if err != nil {
			return nil, err
		}
		if users.bulk.users.Replace || users.bulk.users.Patch {
			history := migrationHistory{namespace: "identity_org_managed_scim_replace_successor", owners: map[migrations.Version]ModuleID{}}
			err = appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 1}, migrationGuard{
				version: 1, schema: "organization", constraints: []string{"command_effects.organization_directory_successor_scope"},
				constraintValue: "identity.scim.user-replace",
			})
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, history)
		}
		if users.bulk.users.Patch {
			history := migrationHistory{namespace: "identity_org_managed_scim_patch_successor", owners: map[migrations.Version]ModuleID{}}
			err = appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 1}, migrationGuard{
				version: 1, schema: "organization", constraints: []string{"command_effects.organization_directory_successor_scope"},
				constraintValue: "identity.scim.user-patch",
			})
			if err != nil {
				return nil, err
			}
			catalog = append(catalog, history)
		}
	}
	canonicalIndex := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == canonicalRequestHistory })
	if canonicalIndex < 0 {
		requests, err := canonicalRequestMigrationHistory(ctx, catalog[0].history)
		if err != nil {
			return nil, err
		}
		canonicalIndex = len(catalog)
		catalog = append(catalog, requests)
	}
	catalog, err = ensureSCIMProjectionHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	projectionIndex := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == scimProjectionHistory })
	canonical := append(slices.Clone(catalog[0].history), catalog[canonicalIndex].history...)
	aliases, err := (kernel.CanonicalSCIMBulkRequestMigrationSource{
		Base: fixedMigrationSource(canonical), Version: scimBulkAliasVersion,
	}).Load(ctx)
	if err != nil {
		return nil, err
	}
	alias := migrationHistory{namespace: scimBulkAliasHistory, history: aliases[len(canonical):],
		owners: map[migrations.Version]ModuleID{scimBulkAliasVersion: "identity/postgres", scimBulkAliasVersion + 1: "identity/postgres"},
		guards: []migrationGuard{{version: scimBulkAliasVersion, schema: "identity", constraints: []string{scimBulkAliasGuard}}},
	}

	projections := catalog[projectionIndex].history
	admission := scimpg.BulkAdmissionMigrationSource{Base: fixedMigrationSource(projections), Version: 4}
	children := scimpg.BulkChildExecutionMigrationSource{Base: admission, Version: 5}
	mutations := scimpg.BulkGroupMutationMigrationSource{Base: children, Version: 6}
	typed := scimpg.BulkTypedValidationMigrationSource{Base: mutations, Version: 7, ValidationVersion: 8}
	full, err := (scimpg.BulkSnapshotValidationMigrationSource{Base: typed, Version: 9, ValidationVersion: 10}).Load(ctx)
	if err != nil {
		return nil, err
	}
	bulk := migrationHistory{namespace: scimBulkHistory, history: full[len(projections):],
		owners: make(map[migrations.Version]ModuleID),
		guards: []migrationGuard{
			{version: 4, schema: "scim", tables: []string{"bulk_requests", "bulk_children"}},
			{version: 5, schema: "scim", columns: []string{"bulk_children.result_code", "bulk_children.result_resource_id", "bulk_children.result_version"}},
			{version: 6, schema: "scim", columns: []string{"bulk_children.group_mutation_input"}},
			{version: 7, schema: "scim", columns: []string{"bulk_children.result_denial_code"}},
			{version: 9, schema: "scim", constraints: []string{"bulk_children.bulk_typed_validation_result_shape"}, constraintValue: "18"},
		},
	}
	for _, step := range bulk.history {
		bulk.owners[step.Version()] = "scim/postgres"
	}
	// Record only the native suffixes. Turning Bulk off must not make the
	// still-selected projection or canonical request history look shortened.
	return append(catalog, alias, bulk), nil
}

func appendManagedSCIMBulkUserDeleteHistory(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	catalog, err := ensureDirectoryMembershipHistory(ctx, catalog)
	if err != nil {
		return nil, err
	}
	// Select the installed SSO-compatible suffixes before expanding their
	// shared constraint. Later SSO enablement must not reapply an older check.
	catalog, err = ensureDirectorySuccessorHistory(ctx, catalog, true)
	if err != nil {
		return nil, err
	}
	history := migrationHistory{namespace: "identity_org_managed_scim_bulk_successor", owners: map[migrations.Version]ModuleID{}}
	err = appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.ManagedSCIMMembershipSuccessorMigrationSource{Version: 1}, migrationGuard{
		version: 1, schema: "organization", constraints: []string{"command_effects.organization_directory_successor_scope"},
		constraintValue: "identity.scim.user-delete",
	})
	if err != nil {
		return nil, err
	}
	return append(catalog, history), nil
}
