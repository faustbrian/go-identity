package reference

import (
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// A selected capability consumer needs the one-use ledger it revokes in; its
// checkpoint is a transactional history and its subject index a native-only
// history after it, both guarded by the objects they install.
func TestUserAnonymizationCapabilityMigrationCatalog(t *testing.T) {
	selected := StoreSet{state: &storeState{features: &featureState{userAnonymization: &userAnonymizationState{capability: &userAnonymizationCapabilityState{}}}}}
	var invalid identity.InvalidInputError
	if _, err := selected.capabilityUserAnonymizationMigrationCatalog(t.Context(), []migrationHistory{{namespace: "identity"}}); !errors.As(err, &invalid) {
		t.Fatal("a capability consumer without the one-use ledger was admitted", err)
	}
	base := []migrationHistory{{namespace: "identity"}, {namespace: "identity_capability"}}
	catalog, err := selected.capabilityUserAnonymizationMigrationCatalog(t.Context(), slices.Clone(base))
	if err != nil || len(catalog) != 4 {
		t.Fatal("capability consumer histories", err, len(catalog))
	}
	checkpoint, index := catalog[2], catalog[3]
	if checkpoint.namespace != UserAnonymizationCapabilityMigrationNamespace || checkpoint.nativeOnly || len(checkpoint.history) != 1 ||
		checkpoint.history[0].TransactionMode() != migrations.TransactionModeDefault ||
		!slices.Equal(checkpoint.guards[0].tables, []string{"capability_identity_user_anonymizations"}) ||
		!slices.Equal(checkpoint.guards[0].functions, []string{"keep_capability_identity_user_anonymization"}) {
		t.Fatal("the checkpoint must be one guarded transactional history")
	}
	if index.namespace != UserAnonymizationCapabilityIndexMigrationNamespace || !index.nativeOnly || !index.nativeAfterReference || len(index.history) != 1 ||
		index.history[0].TransactionMode() != migrations.TransactionModeNone ||
		!slices.Equal(index.guards[0].tables, []string{"capability_identity_one_use_usable_subject_idx"}) {
		t.Fatal("the subject index must be one guarded native-only concurrent history")
	}
	unselected := StoreSet{state: &storeState{features: &featureState{userAnonymization: &userAnonymizationState{}}}}
	if _, err := unselected.capabilityUserAnonymizationMigrationCatalog(t.Context(), slices.Clone(base)); !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_capability_required" {
		t.Fatal("a composed capability ledger without its anonymization consumer was admitted", err)
	}
	plain := []migrationHistory{{namespace: "identity"}}
	if got, err := unselected.capabilityUserAnonymizationMigrationCatalog(t.Context(), slices.Clone(plain)); err != nil || len(got) != len(plain) {
		t.Fatal("a graph without capability issuance needs no capability consumer", err)
	}
	none := StoreSet{state: &storeState{features: &featureState{}}}
	if got, err := none.capabilityUserAnonymizationMigrationCatalog(t.Context(), slices.Clone(base)); err != nil || len(got) != len(base) {
		t.Fatal("a graph without user anonymization needs no capability consumer", err)
	}
}

func TestUserAnonymizationCapabilityRequiresABoundedBatch(t *testing.T) {
	for _, batch := range []uint16{0, 1025} {
		c := StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{Capability: &UserAnonymizationCapabilityConfig{BatchSize: batch}}}
		if err := attachUserAnonymizationCapability(c, ReferenceDependencies{}, &userAnonymizationState{}); err == nil {
			t.Fatal("an out-of-range batch was accepted", batch)
		}
	}
	if err := attachUserAnonymizationCapability(StoreConfiguration{}, ReferenceDependencies{}, &userAnonymizationState{}); err != nil {
		t.Fatal("an unselected consumer must attach nothing", err)
	}
}
