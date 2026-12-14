package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// DirectoryRoleInventorySchema selects the forward schema phase for a native
// directory-role inventory profile. It does not activate or backfill providers.
type DirectoryRoleInventorySchema uint8

const (
	// DirectoryRoleInventoryExpand selects the authoritative provider source
	// projection and nullable deletion fence. This preparation graph cannot
	// initialize features. Commit expansion before selecting validation.
	DirectoryRoleInventoryExpand DirectoryRoleInventorySchema = iota + 1
	// DirectoryRoleInventoryValidate additionally selects the owner's separate
	// constraint validation. Initialization requires the selected schema/history;
	// a usable provider projection is still checked by the native inventory owner.
	DirectoryRoleInventoryValidate
)

func (p DirectoryRoleInventorySchema) valid() bool {
	return p == DirectoryRoleInventoryExpand || p == DirectoryRoleInventoryValidate
}

// ComposeStoresWithDirectoryRoleInventory selects the existing organization
// provider-role source history and SSO lifecycle projector for a configured
// native Group-role profile, independently of enterprise sign-in or HTTP.
// It preserves StoreConfiguration and ordinary ComposeStores behavior.
// Construction performs no I/O, migrations, activation or background work.
//
// Apply expansion and validation separately before initializing this graph.
// Newly created providers are projected by their native SSO owner after the
// trigger is installed. Existing providers are not backfilled: schema readiness
// does not prove a usable projection, and this constructor supplies no adoption
// or provider-lifecycle command for already-enabled providers.
func ComposeStoresWithDirectoryRoleInventory(c StoreConfiguration, d ReferenceDependencies, phase DirectoryRoleInventorySchema) (StoreSet, error) {
	if !phase.valid() || c.DirectorySync == nil || c.DirectorySync.GroupSource == nil || c.DirectorySync.GroupSource.Roles == nil {
		return StoreSet{}, invalidDirectoryRoleInventorySource()
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{directoryRoleInventory: phase})
}

func invalidDirectoryRoleInventorySource() error {
	return identity.InvalidInputError{Field: "reference_directory_role_inventory_source"}
}

const directoryRoleSourceHistory = "identity_organization_provider_roles"
const directoryRoleProviderHistory = "identity_enterprise_oidc"
const directoryProviderAdoptionHistory = "identity_sso_provider_source_adoption"

func directoryProviderAdoptionMigrationHistory(ctx context.Context, phase DirectoryRoleInventorySchema) (migrationHistory, error) {
	// The v2 validation and v3 projector are one activation suffix. Only
	// the v1 expansion must already be applied before planning that suffix.
	history := migrationHistory{namespace: directoryProviderAdoptionHistory, owners: map[migrations.Version]ModuleID{}, activationBoundary: 2}
	if !phase.valid() {
		return migrationHistory{}, invalidDirectoryProviderSourceAdoption()
	}
	deletion, err := (ssopg.ProviderDeletionMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	if err := appendEnterpriseMigration(ctx, &history, "sso/postgres", fixedMigrationSource(deletion[:1]), migrationGuard{
		version: 1, schema: "sso_providers", columns: []string{"providers.deletion_cascade_id"},
		constraints: []string{"providers.providers_deletion_denial_check"}, functions: []string{"keep_provider_deletion_tombstone"},
	}); err != nil {
		return migrationHistory{}, err
	}
	if phase == DirectoryRoleInventoryValidate {
		projection, err := (ssopg.ProviderDeletionRoleProjectionMigrationSource{Version: 3}).Load(ctx)
		if err != nil {
			return migrationHistory{}, err
		}
		// Validation and projector replacement both deliberately reuse objects
		// owned by the preceding histories; a collision guard is not applicable.
		history.history = append(history.history, deletion[1], projection[0])
		history.owners[2], history.owners[3] = "sso/postgres", "sso/postgres"
	}
	return history, nil
}

func directoryRoleInventorySourceHistory(ctx context.Context, phase DirectoryRoleInventorySchema) (migrationHistory, error) {
	if !phase.valid() {
		return migrationHistory{}, invalidDirectoryRoleInventorySource()
	}
	history := migrationHistory{namespace: directoryRoleSourceHistory, owners: map[migrations.Version]ModuleID{}, activationBoundary: 4}
	if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.ProviderRoleGrantMigrationSource{Version: 1}, migrationGuard{
		version: 1, schema: "organization", tables: []string{"provider_role_sources", "provider_role_grants"},
	}); err != nil {
		return migrationHistory{}, err
	}
	if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 2}, migrationGuard{
		version: 2, schema: "organization", functions: []string{"project_provider_role_source", "invalidate_provider_role_source_policy"},
	}); err != nil {
		return migrationHistory{}, err
	}
	deletion, err := (organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 3, ValidationVersion: 4}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	if err := appendEnterpriseMigration(ctx, &history, "organization/postgres", fixedMigrationSource(deletion[:1]), migrationGuard{
		version: 3, schema: "organization", columns: []string{"provider_role_sources.deletion_cascade_id"},
		constraints: []string{"provider_role_sources.organization_provider_role_source_deletion_shape"},
		functions:   []string{"guard_provider_role_source_deletion", "project_provider_role_source_deletion"},
	}); err != nil {
		return migrationHistory{}, err
	}
	if phase == DirectoryRoleInventoryValidate {
		// The native validation only validates v3's existing constraint. A
		// schema collision guard here would reject its already-owned schema.
		validation := deletion[1]
		history.history = append(history.history, validation)
		history.owners[validation.Version()] = "organization/postgres"
	}
	return history, nil
}

func directoryRoleInventorySourceCatalog(ctx context.Context, catalog []migrationHistory, phase DirectoryRoleInventorySchema) ([]migrationHistory, error) {
	roles, err := directoryRoleInventorySourceHistory(ctx, phase)
	if err != nil {
		return nil, err
	}
	// Keep the canonical provider allocation intact. Selecting version 7 alone
	// would put later enterprise login versions 5-6 behind an installed step.
	// These empty stores do not select a sign-in service or HTTP transport.
	providers, err := enterpriseProviderMigrationHistory(ctx, true, true)
	if err != nil {
		return nil, err
	}
	selected := slices.Clone(catalog)
	roleIndex := slices.IndexFunc(selected, func(h migrationHistory) bool { return h.namespace == roles.namespace })
	providerIndex := slices.IndexFunc(selected, func(h migrationHistory) bool { return h.namespace == providers.namespace })
	if roleIndex >= 0 {
		if err := directoryRoleInventoryCompatiblePrefix(selected[roleIndex], roles); err != nil {
			return nil, err
		}
		selected[roleIndex] = roles
	} else if providerIndex >= 0 {
		selected = slices.Insert(selected, providerIndex, roles)
		roleIndex, providerIndex = providerIndex, providerIndex+1
	} else {
		selected = append(selected, roles)
		roleIndex = len(selected) - 1
	}
	if providerIndex >= 0 {
		if roleIndex > providerIndex {
			return nil, invalidDirectoryRoleInventorySource()
		}
		if err := directoryRoleInventoryCompatiblePrefix(selected[providerIndex], providers); err != nil {
			return nil, err
		}
		selected[providerIndex] = providers
	} else {
		selected = append(selected, providers)
	}
	return selected, nil
}

func directoryRoleInventoryCompatiblePrefix(before, after migrationHistory) error {
	if len(before.history) > len(after.history) || before.nativeOnly || before.nativeAfterReference || before.preflight != "" {
		return invalidDirectoryRoleInventorySource()
	}
	for i, old := range before.history {
		current := after.history[i]
		if old.Version() != current.Version() || old.Name() != current.Name() || old.Checksum() != current.Checksum() ||
			old.TransactionMode() != current.TransactionMode() || before.owners[old.Version()] != after.owners[current.Version()] {
			return invalidDirectoryRoleInventorySource()
		}
	}
	return nil
}

func (s StoreSet) requireDirectoryInventoryMigrations(ctx context.Context) error {
	f := s.state.features
	directory := f.directorySync
	phase := f.directoryProviderSourceSchema()
	if phase == 0 {
		return nil
	}
	if phase != DirectoryRoleInventoryValidate {
		return identity.UnavailableError{}
	}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/postgres", "organization/postgres", "sso/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 3 {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	selected, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	selected = slices.DeleteFunc(slices.Clone(selected), func(history migrationHistory) bool {
		switch history.namespace {
		case "identity_social_kernel", directoryRoleSourceHistory, directoryRoleProviderHistory:
			return false
		case directoryProviderAdoptionHistory:
			return !f.directoryProviderSourceAdoptionSchema.valid() && f.ssoProviderDeletion == nil
		case ssoProviderDeletionAdmissionHistory:
			return f.ssoProviderDeletion == nil
		case directoryTeamGrantHistory, directoryTeamRoleHistory, directoryMemberInventoryHistory:
			return directory == nil || !directory.memberInventorySchema.valid()
		default:
			return true
		}
	})
	present, err := readinessSchemaPresent(ctx, s.state, selected)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}

func (f *featureState) directoryProviderSourceSchema() DirectoryRoleInventorySchema {
	if f.directoryProviderSourceAdoptionSchema.valid() {
		return f.directoryProviderSourceAdoptionSchema
	}
	if f.ssoProviderDeletion != nil {
		return DirectoryRoleInventoryValidate
	}
	return f.directorySync.providerSourceSchema()
}
