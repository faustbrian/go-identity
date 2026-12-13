package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestDirectoryGroupPreviewSelectionIsIndependentOfUser(t *testing.T) {
	state := &storeState{features: &featureState{
		composed: true,
		directorySync: &directorySyncState{scope: DirectorySyncConfiguration{
			GroupPreview: DirectoryGroupPreviewValidate,
		}},
	}}
	if !directoryGroupPreviewReady(state) || directoryUserPreviewReady(state) {
		t.Fatal("validated Group preview did not remain independent of User preview")
	}
	if state.features.directoryInventoryPreviewEpochPhase() != DirectoryUserPreviewValidate {
		t.Fatal("Group-only validation lost the shared native SCIM epoch")
	}
	state.features.directoryUserPreviewSchema = DirectoryUserPreviewValidate
	state.features.directorySync.scope.GroupPreview = DirectoryGroupPreviewExpand
	if directoryGroupPreviewReady(state) || !directoryUserPreviewReady(state) {
		t.Fatal("User selection supplied Group runtime readiness during migration-only Expand")
	}
	if err := (StoreSet{state: state}).requireDirectoryUserPreviewMigrations(t.Context()); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a validated sibling preview incorrectly allowed both profiles to initialize during Group Expand", err)
	}
}
