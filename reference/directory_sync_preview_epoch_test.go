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
	scimpg "github.com/faustbrian/go-scim/postgres"
)

const NativeDirectorySourceEpochTriggersQueryForTest = nativeDirectorySourceEpochTriggersQuery

func TestDirectoryUserPreviewEpochPreservesNativeHistoryAndRetainsLaterSuffix(t *testing.T) {
	ctx := t.Context()
	ordinary, err := ensureSCIMProjectionHistory(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	before := ordinary[0]
	native, err := (scimpg.DirectorySourceEpochMigrationSource{Base: fixedMigrationSource(before.history), Version: 4}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []DirectoryUserPreviewSchema{DirectoryUserPreviewExpand, DirectoryUserPreviewValidate} {
		selected, err := appendDirectoryUserPreviewEpochCatalog(ctx, ordinary, phase)
		if err != nil || len(selected) != 1 || selected[0].namespace != scimProjectionHistory || !slices.Equal(selected[0].history, native) {
			t.Fatal("preview did not append the unmodified native epoch to its original physical history", phase, err)
		}
		if !slices.Equal(ordinary[0].history, before.history) || !reflect.DeepEqual(ordinary[0].owners, before.owners) || len(before.owners) != 3 {
			t.Fatal("preview mutated the caller's ordinary SCIM history")
		}
		repeated, err := appendDirectoryUserPreviewEpochCatalog(ctx, selected, phase)
		if err != nil || !reflect.DeepEqual(repeated, selected) {
			t.Fatal("repeat preview selection duplicated or changed installed history", err)
		}
		later, err := migrations.NewMigration(5, "retained_native_suffix", migrations.TransactionModeDefault, "SELECT 1", "")
		if err != nil {
			t.Fatal(err)
		}
		selected[0].history = append(slices.Clone(selected[0].history), later)
		selected[0].owners[5] = "scim/postgres"
		retained, err := appendDirectoryUserPreviewEpochCatalog(ctx, selected, phase)
		if err != nil || !reflect.DeepEqual(retained, selected) {
			t.Fatal("preview selection shortened a retained native suffix", err)
		}
	}
	off, err := appendDirectoryUserPreviewEpochCatalog(ctx, ordinary, 0)
	if err != nil || !reflect.DeepEqual(off, ordinary) {
		t.Fatal("ordinary selection changed the SCIM history", err)
	}
}

func TestDirectoryUserPreviewEpochRejectsConflictingOrMissingAuthority(t *testing.T) {
	ctx := t.Context()
	ordinary, err := ensureSCIMProjectionHistory(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := migrations.NewMigration(4, "other_owner_epoch", migrations.TransactionModeDefault, "SELECT 1", "")
	if err != nil {
		t.Fatal(err)
	}
	conflict := ordinary[0]
	conflict.history = append(slices.Clone(conflict.history), wrong)
	missingEpoch := ordinary[0]
	later, err := migrations.NewMigration(5, "later_without_epoch", migrations.TransactionModeDefault, "SELECT 1", "")
	if err != nil {
		t.Fatal(err)
	}
	missingEpoch.history = append(slices.Clone(missingEpoch.history), later)
	wrongOwner := ordinary[0]
	wrongOwner.owners = map[migrations.Version]ModuleID{1: "scim/postgres", 2: "other/postgres", 3: "scim/postgres"}
	for _, input := range [][]migrationHistory{nil, {ordinary[0], ordinary[0]}, {conflict}, {missingEpoch}, {wrongOwner}} {
		if got, err := appendDirectoryUserPreviewEpochCatalog(ctx, input, DirectoryUserPreviewValidate); got != nil || !errors.As(err, new(identity.ConflictError)) {
			t.Fatal("preview admitted missing, duplicate or conflicting native projection authority", err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := appendDirectoryUserPreviewEpochCatalog(canceled, ordinary, DirectoryUserPreviewExpand); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("preview selection lost cancellation", err)
	}
	if got, err := appendDirectoryUserPreviewEpochCatalog(ctx, ordinary, DirectoryUserPreviewValidate+1); got != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("preview admitted an unknown schema phase", err)
	}
	if got, err := appendDirectoryUserPreviewEpochCatalog(nil, ordinary, DirectoryUserPreviewExpand); got != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("preview admitted a missing context", err)
	}
}

func TestDirectoryUserPreviewEpochAndBulkInstallInEitherOrder(t *testing.T) {
	ctx := t.Context()
	root, err := (kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 1017}, Version: 1018,
	}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := directorySyncSourceMigrationCatalog(ctx, []migrationHistory{{history: root}}, directorySyncSourceMigrations{users: true})
	if err != nil {
		t.Fatal(err)
	}
	stores := StoreSet{state: &storeState{features: &featureState{scimBulk: &scimBulkState{}}}}
	bulk, err := stores.scimBulkMigrationCatalog(ctx, slices.Clone(ordinary))
	if err != nil {
		t.Fatal(err)
	}
	combined, err := appendDirectoryUserPreviewEpochCatalog(ctx, bulk, DirectoryUserPreviewValidate)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := appendDirectoryUserPreviewEpochCatalog(ctx, ordinary, DirectoryUserPreviewValidate)
	if err != nil {
		t.Fatal(err)
	}
	for _, installed := range [][]migrationHistory{bulk, preview, combined} {
		for _, prior := range installed {
			index := slices.IndexFunc(combined, func(h migrationHistory) bool { return h.namespace == prior.namespace })
			if index < 0 {
				t.Fatal("combined selection removed an installed physical ledger", prior.namespace)
			}
			records := make([]migrations.Record, 0, len(prior.history))
			for _, step := range prior.history {
				record, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Unix(1, 0), 0, false)
				if err != nil {
					t.Fatal(err)
				}
				records = append(records, record)
			}
			if _, err := migrations.PlanUp(combined[index].history, records); err != nil {
				t.Fatal("enabling preview and Bulk required renumbering or replacing an installed native step", prior.namespace, err)
			}
		}
	}
	if len(preview) != len(ordinary) || slices.ContainsFunc(preview, func(h migrationHistory) bool { return h.namespace == scimBulkHistory }) {
		t.Fatal("preview-only selection implicitly selected Bulk history")
	}
}

func TestDirectoryUserPreviewAvailabilityRequiresValidatedExplicitSelection(t *testing.T) {
	if directoryUserPreviewReady(nil) || directoryUserPreviewReady(&storeState{}) {
		t.Fatal("missing graph selected preview")
	}
	state := &storeState{features: &featureState{composed: true}}
	for _, phase := range []DirectoryUserPreviewSchema{0, DirectoryUserPreviewExpand, DirectoryUserPreviewValidate, DirectoryUserPreviewValidate + 1} {
		state.features.directoryUserPreviewSchema = phase
		if got := directoryUserPreviewReady(state); got != (phase == DirectoryUserPreviewValidate) {
			t.Fatal("preview availability did not require the exact validated phase", phase, got)
		}
	}
	state.features.directoryUserPreviewSchema = DirectoryUserPreviewValidate
	state.features.composed = false
	if directoryUserPreviewReady(state) {
		t.Fatal("uncomposed graph selected preview")
	}
	state.features.composed = true
	state.closed = true
	if directoryUserPreviewReady(state) {
		t.Fatal("closed graph retained preview availability")
	}
}

func TestDirectoryUserPreviewSelectionRequiresExistingUserSource(t *testing.T) {
	for _, config := range []StoreConfiguration{{}, {DirectorySync: &DirectorySyncConfiguration{}}, {DirectorySync: &DirectorySyncConfiguration{GroupSource: &DirectoryGroupSourceConfiguration{}}}} {
		if _, err := ComposeStoresWithDirectoryUserPreview(config, ReferenceDependencies{}, DirectoryUserPreviewValidate); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("preview constructor admitted a missing User source", err)
		}
	}
	config := StoreConfiguration{DirectorySync: &DirectorySyncConfiguration{UserSource: &DirectoryUserSourceConfiguration{}}}
	for _, phase := range []DirectoryUserPreviewSchema{0, DirectoryUserPreviewValidate + 1} {
		if _, err := ComposeStoresWithDirectoryUserPreview(config, ReferenceDependencies{}, phase); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("preview constructor admitted an unknown schema phase", phase, err)
		}
	}
}

func TestDirectoryUserPreviewStartupRequiresValidatedInstalledNativeAuthority(t *testing.T) {
	state := &storeState{features: &featureState{directorySync: &directorySyncState{users: &directoryUserSource{}}}}
	stores := StoreSet{state: state}
	if err := stores.requireDirectoryUserPreviewMigrations(t.Context()); err != nil {
		t.Fatal("default source selection acquired a new startup dependency", err)
	}
	for _, phase := range []DirectoryUserPreviewSchema{DirectoryUserPreviewExpand, DirectoryUserPreviewValidate, DirectoryUserPreviewValidate + 1} {
		state.features.directoryUserPreviewSchema = phase
		if err := stores.requireDirectoryUserPreviewMigrations(t.Context()); !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("preview startup accepted expansion, an unknown phase or missing installed native authority", phase, err)
		}
	}
}

func TestDirectoryUserPreviewInitializationFailsClosedBeforeNativeServing(t *testing.T) {
	for _, phase := range []DirectoryUserPreviewSchema{DirectoryUserPreviewExpand, DirectoryUserPreviewValidate} {
		state := &storeState{lifetime: context.Background(), features: &featureState{composed: true, timeout: time.Second,
			directoryUserPreviewSchema: phase, directorySync: &directorySyncState{users: &directoryUserSource{}}}}
		features := FeatureSet{state: state}
		if err := features.Initialize(t.Context()); !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("FeatureSet.Initialize bypassed expansion or missing installed epoch authority", phase, err)
		}
		if state.features.ready || state.features.initializing || state.active != 0 {
			t.Fatal("failed preview startup published serving state or retained graph activity")
		}
	}
}
