package reference

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestDirectoryRoleInventoryCompositionRequiresExplicitNativeRoleSelection(t *testing.T) {
	for _, test := range []struct {
		name  string
		phase DirectoryRoleInventorySchema
		c     StoreConfiguration
	}{
		{name: "zero phase"},
		{name: "unknown phase", phase: DirectoryRoleInventorySchema(255)},
		{name: "missing directory", phase: DirectoryRoleInventoryExpand},
		{name: "missing source", phase: DirectoryRoleInventoryExpand, c: StoreConfiguration{DirectorySync: &DirectorySyncConfiguration{}}},
		{name: "missing roles", phase: DirectoryRoleInventoryExpand, c: StoreConfiguration{DirectorySync: &DirectorySyncConfiguration{GroupSource: &DirectoryGroupSourceConfiguration{}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			stores, err := ComposeStoresWithDirectoryRoleInventory(test.c, ReferenceDependencies{}, test.phase)
			if stores.state != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("an absent explicit native role/source phase selected a store graph", err)
			}
		})
	}
}

func TestDirectoryRoleInventoryCatalogIsOptInAndPreservesOrdinaryHistories(t *testing.T) {
	ctx := t.Context()
	base, err := migrations.NewMigration(1, "identity_base", migrations.TransactionModeDefault, "SELECT 1", "")
	if err != nil {
		t.Fatal(err)
	}
	shared, err := (kernel.RequestKeyMigrationSource{Base: fixedMigrationSource{base}, Version: 1017}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	input := []migrationHistory{{history: shared}}
	directory := &directorySyncState{groups: &directoryGroupSource{roles: &directoryGroupRoleSource{}}}
	store := StoreSet{state: &storeState{features: &featureState{directorySync: directory}}}
	ordinary, err := store.directorySyncMigrationCatalog(ctx, input)
	if err != nil || slices.ContainsFunc(ordinary, func(h migrationHistory) bool { return h.namespace == directoryRoleSourceHistory }) {
		t.Fatal("ordinary Group-role selection installed the optional authenticated source history", err)
	}
	for _, phase := range []DirectoryRoleInventorySchema{DirectoryRoleInventoryExpand, DirectoryRoleInventoryValidate} {
		directory.roleInventorySchema = phase
		selected, err := store.directorySyncMigrationCatalog(ctx, input)
		if err != nil {
			t.Fatal("explicit directory-only source selection failed", phase, err)
		}
		for _, before := range ordinary {
			index := slices.IndexFunc(selected, func(h migrationHistory) bool { return h.namespace == before.namespace })
			if index < 0 {
				t.Fatal("opt-in removed an ordinary history", before.namespace)
			}
			after := selected[index]
			if before.namespace == directoryRoleProviderHistory {
				if err := directoryRoleInventoryCompatiblePrefix(before, after); err != nil || len(before.history) != 4 || len(after.history) != 7 {
					t.Fatal("opt-in rewrote the canonical provider predecessor instead of extending its exact prefix", err)
				}
			} else if !reflect.DeepEqual(before, after) {
				t.Fatal("opt-in changed an unrelated installed history", before.namespace)
			}
		}
	}
	directory.roleInventorySchema = 0
	again, err := store.directorySyncMigrationCatalog(ctx, input)
	if err != nil || !reflect.DeepEqual(again, ordinary) {
		t.Fatal("selecting an optional profile mutated the original Apply-only catalog", err)
	}
}

func TestDirectoryRoleInventoryCatalogUsesPublishedOwnerSuffixAndSeparateValidation(t *testing.T) {
	ctx := t.Context()
	expanded, err := directoryRoleInventorySourceCatalog(ctx, nil, DirectoryRoleInventoryExpand)
	if err != nil || len(expanded) != 2 || expanded[0].namespace != directoryRoleSourceHistory || expanded[1].namespace != directoryRoleProviderHistory {
		t.Fatal("directory-only profile did not select the real organization source before the real SSO trigger", err)
	}
	validated, err := directoryRoleInventorySourceCatalog(ctx, expanded, DirectoryRoleInventoryValidate)
	if err != nil || len(validated) != len(expanded) || len(expanded[0].history) != 3 || len(validated[0].history) != 4 ||
		expanded[0].activationBoundary != 4 || validated[0].activationBoundary != 4 {
		t.Fatal("validation did not append its separately planned owner step", err)
	}
	native, err := (organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 3, ValidationVersion: 4}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, migration := range native {
		if got := validated[0].history[i+2]; got.Version() != migration.Version() || got.Checksum() != migration.Checksum() {
			t.Fatal("Reference replaced or rewrote published source-deletion SQL")
		}
	}
	for i, migration := range expanded[0].history {
		if got := validated[0].history[i]; got.Version() != migration.Version() || got.Checksum() != migration.Checksum() {
			t.Fatal("validation changed the installed expansion prefix")
		}
	}
	if !reflect.DeepEqual(expanded[1], validated[1]) {
		t.Fatal("validation reran or changed the provider/source trigger history")
	}
	if !reflect.DeepEqual(expanded[0].guards, validated[0].guards) {
		t.Fatal("constraint validation claimed a pre-existing schema or object as a new collision")
	}
	expansion := migrationSnapshot{history: expanded[0], statuses: expanded[0].project(nil)}
	if plan, err := buildMigrationPlan([]migrationSnapshot{expansion}, []ModuleID{"organization/postgres"}); err != nil || len(plan.Steps) != 3 {
		t.Fatal("the expansion prefix could not be planned independently", err)
	}
	validation := migrationSnapshot{history: validated[0], statuses: validated[0].project(nil)}
	if _, err := buildMigrationPlan([]migrationSnapshot{validation}, []ModuleID{"organization/postgres"}); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("one migration command could combine deletion expansion and validation", err)
	}
	for i, migration := range expanded[0].history {
		record, err := migrations.NewRecord(migrations.RecordKindMigration, migration.Version(), migration.Name(), migration.Checksum(), time.Unix(int64(i+1), 0), time.Second, false)
		if err != nil {
			t.Fatal(err)
		}
		validation.records = append(validation.records, record)
	}
	validation.statuses = validation.history.project(validation.records)
	if plan, err := buildMigrationPlan([]migrationSnapshot{validation}, []ModuleID{"organization/postgres"}); err != nil || len(plan.Steps) != 1 || plan.Steps[0].FromVersion != 3 || plan.Steps[0].ToVersion != 4 {
		t.Fatal("an installed expansion did not plan only the native validation successor", err)
	}
}

func TestDirectoryRoleInventoryCatalogReusesEnterpriseProviderAndRolePrefixes(t *testing.T) {
	ctx := t.Context()
	roles, err := directoryRoleInventorySourceHistory(ctx, DirectoryRoleInventoryExpand)
	if err != nil {
		t.Fatal(err)
	}
	roles.history = roles.history[:2]
	roles.guards = roles.guards[:2]
	delete(roles.owners, 3)
	roles.activationBoundary = 0
	providers, err := enterpriseProviderMigrationHistory(ctx, true, true)
	if err != nil {
		t.Fatal(err)
	}
	input := []migrationHistory{roles, providers}
	selected, err := directoryRoleInventorySourceCatalog(ctx, input, DirectoryRoleInventoryValidate)
	if err != nil || len(selected) != 2 || len(selected[0].history) != 4 || !reflect.DeepEqual(selected[1], providers) {
		t.Fatal("combined enterprise and directory selection duplicated a physical source history", err)
	}
	if len(input[0].history) != 2 || len(input[0].owners) != 2 || len(input[0].guards) != 2 || input[0].activationBoundary != 0 {
		t.Fatal("directory selection modified the caller's existing enterprise prefix")
	}
	repeated, err := directoryRoleInventorySourceCatalog(ctx, selected, DirectoryRoleInventoryValidate)
	if err != nil || !reflect.DeepEqual(repeated, selected) {
		t.Fatal("repeated explicit selection duplicated or changed an already-selected owner history", err)
	}
}

func TestDirectoryRoleInventorySourceRejectsCancellationAndUnknownHistory(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if catalog, err := directoryRoleInventorySourceCatalog(ctx, nil, DirectoryRoleInventoryExpand); err == nil || catalog != nil {
		t.Fatal("canceled source selection disclosed a partial catalog")
	}
	if catalog, err := directoryRoleInventorySourceCatalog(t.Context(), nil, 0); err == nil || catalog != nil {
		t.Fatal("zero source phase selected owner migrations")
	}
	providers, err := enterpriseProviderMigrationHistory(t.Context(), true, false)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := migrations.NewMigration(1, "different_provider", migrations.TransactionModeDefault, "SELECT 2", "")
	if err != nil {
		t.Fatal(err)
	}
	providers.history[0] = changed
	if catalog, err := directoryRoleInventorySourceCatalog(t.Context(), []migrationHistory{providers}, DirectoryRoleInventoryExpand); err == nil || catalog != nil {
		t.Fatal("an unknown provider predecessor was silently replaced by the selected native history")
	}
}
