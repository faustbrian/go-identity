package reference

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizationPhoneResetRequestInputSelection(t *testing.T) {
	ctx := t.Context()
	selection := &userAnonymizationState{}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: selection}}}
	features := FeatureSet{state: stores.state}
	if source, err := stores.UserAnonymizationPhoneResetRequestInputMigrationSource(); source != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default graph offered input history", err)
	}

	selection.phoneResetRequestInputHistory = true
	if worker, err := features.UserAnonymizationPhoneResetRequestInputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retaining input history activated dispatch", err)
	}
	if source, err := stores.UserAnonymizationPhoneResetRequestOutputMigrationSource(); source != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retaining input history selected output history", err)
	}
	index, err := stores.UserAnonymizationPhoneResetRequestOriginMigrationSource()
	if err != nil {
		t.Fatal("input-only graph did not expose the shared origin index", err)
	}
	guard, err := stores.UserAnonymizationPhoneResetRequestInputMigrationSource()
	if err != nil {
		t.Fatal("retained guard unavailable", err)
	}
	indexSteps, err := index.Load(ctx)
	if err != nil || len(indexSteps) != 1 || indexSteps[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("shared origin index lost concurrent installation", err)
	}
	guardSteps, err := guard.Load(ctx)
	if err != nil || len(guardSteps) != 1 {
		t.Fatal("expected one forward input guard", err)
	}
	inputOnly, err := stores.userAnonymizationPhoneResetRequestInputMigrationCatalog(ctx, nil)
	if err != nil || len(inputOnly) != 2 || inputOnly[0].namespace != UserAnonymizationPhoneResetRequestOriginIndexNamespace ||
		inputOnly[1].namespace != UserAnonymizationPhoneResetRequestInputMigrationNamespace ||
		!slices.Equal(inputOnly[0].history, indexSteps) || !slices.Equal(inputOnly[1].history, guardSteps) ||
		!inputOnly[0].nativeAfterReference || !inputOnly[1].nativeAfterReference {
		t.Fatal("input-only catalog must apply the native guard after the same origin index", err)
	}

	selection.phoneResetRequestOutputHistory = true
	output, err := stores.userAnonymizationPhoneResetRequestOutputMigrationCatalog(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	both, err := stores.userAnonymizationPhoneResetRequestInputMigrationCatalog(ctx, output)
	if err != nil || len(output) != 2 || len(both) != 3 || both[0].namespace != inputOnly[0].namespace ||
		!slices.Equal(both[0].history, output[0].history) || !slices.Equal(both[1].history, output[1].history) || !slices.Equal(both[2].history, guardSteps) {
		t.Fatal("selecting both sweeps must not change or duplicate earlier history", err)
	}
	value := UserAnonymizationPhoneResetRequestInputSweepResult{NextAfter: "redaction-test-origin", Drained: true, Disposed: 1}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if fmt.Sprintf(format, value) != "reference.UserAnonymizationPhoneResetRequestInputSweepResult(redacted)" {
			t.Fatal("input sweep diagnostics exposed its command cursor")
		}
	}
}
