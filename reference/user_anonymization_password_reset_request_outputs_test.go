package reference

import (
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizationPasswordResetRequestOutputSelection(t *testing.T) {
	ctx := t.Context()
	var worker *UserAnonymizationPasswordResetRequestOutputWorker
	if got, err := worker.Sweep(ctx, kernel.UserAnonymizeCascadeScope{}, "", 1); got != (UserAnonymizationPasswordResetRequestOutputSweepResult{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("nil worker did not fail closed")
	}
	state := &userAnonymizationState{}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: state}}}
	features := FeatureSet{state: stores.state}
	if source, err := stores.UserAnonymizationPasswordResetRequestOutputMigrationSource(); source != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default graph offered reset request output history")
	}
	state.phoneResetOutputHistory = true
	phone, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(phone) != 2 || len(phone[0].history) != 8 {
		t.Fatal("cannot obtain existing phone output history", err)
	}
	state.phoneResetOutputHistory = false
	state.resetRequestOutputHistory = true
	if w, err := features.UserAnonymizationPasswordResetRequestOutputs(); w != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retained history enabled worker dispatch")
	}
	if _, err := stores.UserAnonymizationResetDeliveryMigrationSource(); err != nil {
		t.Fatal("retained output history did not select the shared Capability index", err)
	}
	index, err := stores.userAnonymizationResetDeliveryMigrationCatalog(ctx, nil)
	if err != nil || len(index) != 1 || index[0].namespace != UserAnonymizationResetDeliveryIndexNamespace {
		t.Fatal("retained output history did not select exactly one native Capability index", err)
	}
	state.resetDeliveryEnabled = true
	shared, err := stores.userAnonymizationResetDeliveryMigrationCatalog(ctx, nil)
	if err != nil || len(shared) != 1 || !slices.Equal(index[0].history, shared[0].history) {
		t.Fatal("independent reset workers changed or duplicated the shared index", err)
	}
	outputs, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, shared)
	if err != nil || len(outputs) != 3 || !slices.Equal(outputs[1].history, phone[0].history) ||
		outputs[2].namespace != UserAnonymizationPasswordResetRequestOutputMigrationNamespace || !outputs[2].nativeOnly || !outputs[2].nativeAfterReference {
		t.Fatal("new native successor changed the immutable output prefix or selected a phone dispatch index", err)
	}
	source, err := stores.UserAnonymizationPasswordResetRequestOutputMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	steps, err := source.Load(ctx)
	if err != nil || len(steps) != 2 || !slices.Equal(steps, outputs[2].history) {
		t.Fatal("native source must expose the same expansion and validation steps as readiness", err)
	}
	state.phoneResetOutputHistory = true
	together, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, shared)
	if err != nil || len(together) != 4 || !slices.Equal(together[1].history, outputs[1].history) ||
		together[2].namespace != phone[1].namespace || !slices.Equal(together[3].history, steps) {
		t.Fatal("later phone dispatch did not preserve the installed output history", err)
	}
}
