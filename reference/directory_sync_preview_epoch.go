package reference

import (
	"context"
	"maps"
	"slices"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

// DirectoryUserPreviewSchema selects the retained native SCIM source epoch
// independently of the direct User executor and HTTP.
type DirectoryUserPreviewSchema uint8

const (
	// DirectoryUserPreviewExpand installs the native source epoch before any
	// page preview is enabled. It is a migration-only selection.
	DirectoryUserPreviewExpand DirectoryUserPreviewSchema = iota + 1
	// DirectoryUserPreviewValidate retains the same forward history and permits
	// preview after initialization verifies its installed native identity.
	// The native epoch source has no additional constraint-validation migration.
	DirectoryUserPreviewValidate
)

func (p DirectoryUserPreviewSchema) valid() bool {
	return p == DirectoryUserPreviewExpand || p == DirectoryUserPreviewValidate
}

// ComposeStoresWithDirectoryUserPreview selects bounded retained User preview
// for the existing native User source. First apply Expand, then select Validate
// before initializing the graph. Construction performs no I/O or background work.
// Keep Validate selected when disabling UserSource.Apply: reverting runtime
// selection must retain the epoch and triggers used by older native writers.
func ComposeStoresWithDirectoryUserPreview(c StoreConfiguration, d ReferenceDependencies, phase DirectoryUserPreviewSchema) (StoreSet, error) {
	if !phase.valid() || c.DirectorySync == nil || c.DirectorySync.UserSource == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_directory_user_preview"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{directoryUserPreview: phase})
}

// directoryUserPreviewReady is called after the ordinary initialized tenant
// lifetime gate. It owns its lock; callers must not hold state.mu.
func directoryUserPreviewReady(state *storeState) bool {
	if state == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return !state.closed && state.features != nil && state.features.composed &&
		state.features.directoryUserPreviewSchema == DirectoryUserPreviewValidate
}

func (s StoreSet) requireDirectoryUserPreviewMigrations(ctx context.Context) error {
	f := s.state.features
	user, group := f.directoryUserPreviewSchema, f.directoryGroupPreviewPhase()
	mixed := f.directorySync.mixedSource()
	sourcePass := mixed != nil && mixed.sourcePass
	if user == 0 && group == 0 && !sourcePass {
		return nil
	}
	if user != 0 && user != DirectoryUserPreviewValidate || group != 0 && group != DirectoryGroupPreviewValidate {
		return identity.UnavailableError{}
	}
	modules := []ModuleID{"scim/postgres"}
	if sourcePass {
		modules = append(modules, "sso/postgres")
	}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != len(modules) {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return err
	}
	// Other owners retain their own startup gates. Select just the physical
	// source epoch and, for the mutating worker, its matching native frontier.
	var selected []migrationHistory
	for _, history := range catalog {
		switch {
		case history.namespace == scimProjectionHistory && history.owners[4] == "scim/postgres":
			selected = append(selected, history)
		case sourcePass && history.namespace == directorySyncGenerationHistory && history.owners[3] == "sso/postgres":
			selected = append(selected, history)
		}
	}
	if len(selected) != len(modules) {
		return identity.UnavailableError{}
	}
	present, err := readinessSchemaPresent(ctx, s.state, selected)
	if err != nil {
		return err
	}
	if !present {
		return identity.UnavailableError{}
	}
	return s.requireNativeDirectorySourceEpochTriggers(ctx)
}

// Both separately selected User and Group previews rely on the same native
// v4 epoch. Its migration ledger does not prove that the two projection
// triggers still fire for ordinary writes. Keep this check scoped to those
// exact native definitions rather than introducing a general trigger gate.
func (s StoreSet) requireNativeDirectorySourceEpochTriggers(ctx context.Context) error {
	var ready bool
	if err := s.state.pool.Raw().QueryRow(ctx, nativeDirectorySourceEpochTriggersQuery).Scan(&ready); err != nil {
		return checkFailure(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return ctx.Err()
}

// directory_source_epoch_migration.go installs unconditional AFTER ROW
// INSERT/UPDATE/DELETE triggers (pg_trigger type 1|4|8|16=29) on these exact
// owners. Replica-only or disabled triggers cannot protect ordinary writers.
const nativeDirectorySourceEpochTriggersQuery = `SELECT NOT EXISTS (
 SELECT 1 FROM (VALUES
  ('scim.users'::text,'scim_user_directory_source_epoch'::pg_catalog.name),
  ('scim.groups'::text,'scim_group_directory_source_epoch'::pg_catalog.name)
 ) g(relation_name,trigger_name) WHERE NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass(g.relation_name) AND t.tgname=g.trigger_name
   AND t.tgfoid=pg_catalog.to_regprocedure('scim.advance_directory_source_epoch()')
   AND t.tgtype=29::smallint AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal
   AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgattr=''::pg_catalog.int2vector
   AND t.tgconstraint=0 AND t.tgparentid=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred))`

// appendDirectoryUserPreviewEpochCatalog runs after Bulk and managed SCIM have
// composed their original suffixes from projection v1..v3. Native BulkAdmission
// uses v4 in its own ledger, so feeding this expanded prefix back into that
// source would change its contract. Only the original projection ledger grows.
func appendDirectoryUserPreviewEpochCatalog(ctx context.Context, catalog []migrationHistory, phase DirectoryUserPreviewSchema) ([]migrationHistory, error) {
	if phase == 0 {
		return catalog, nil
	}
	if !phase.valid() || ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_directory_user_preview"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	projectionIndex := -1
	for i, history := range catalog {
		if history.namespace != scimProjectionHistory {
			continue
		}
		if projectionIndex >= 0 {
			return nil, identity.ConflictError{}
		}
		projectionIndex = i
	}
	if projectionIndex < 0 {
		return nil, identity.ConflictError{}
	}

	base := scimpg.MigrationSource{Version: 1}
	users := scimpg.UsersMigrationSource{Base: base, Version: 2}
	groups := scimpg.GroupsMigrationSource{Base: users, Version: 3}
	native, err := (scimpg.DirectorySourceEpochMigrationSource{Base: groups, Version: 4}).Load(ctx)
	if err != nil {
		return nil, err
	}
	projection := catalog[projectionIndex]
	prefix := native[:len(native)-1]
	if len(projection.history) < len(prefix) || !slices.Equal(projection.history[:len(prefix)], prefix) {
		return nil, identity.ConflictError{}
	}
	for _, step := range prefix {
		if projection.owners[step.Version()] != "scim/postgres" {
			return nil, identity.ConflictError{}
		}
	}
	epoch := native[len(native)-1]
	if len(projection.history) > len(prefix) {
		if projection.history[len(prefix)] != epoch || projection.owners[epoch.Version()] != "scim/postgres" {
			return nil, identity.ConflictError{}
		}
		// A later native suffix is retained, never silently replaced by v4.
		return catalog, nil
	}

	projection.history = append(slices.Clone(projection.history), epoch)
	projection.owners = maps.Clone(projection.owners)
	projection.owners[epoch.Version()] = "scim/postgres"
	projection.guards = append(slices.Clone(projection.guards), migrationGuard{
		version: migrations.Version(4), schema: "scim", columns: []string{"connections.inventory_epoch"},
		constraints: []string{"connections.scim_directory_source_epoch_range"}, functions: []string{"advance_directory_source_epoch"},
	})
	selected := slices.Clone(catalog)
	selected[projectionIndex] = projection
	return selected, nil
}
