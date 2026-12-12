package reference

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizationPhoneResetRequestOutputSelection(t *testing.T) {
	ctx := t.Context()
	var worker *UserAnonymizationPhoneResetRequestOutputWorker
	if got, err := worker.Sweep(ctx, kernel.UserAnonymizeCascadeScope{}, "", 1); got != (UserAnonymizationPhoneResetRequestOutputSweepResult{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("nil phone request worker returned cursor or drained progress")
	}
	selected := &userAnonymizationState{}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: selected}}}
	features := FeatureSet{state: stores.state}
	if source, err := stores.UserAnonymizationPhoneResetRequestOutputMigrationSource(); source != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default graph offered phone request output history")
	}
	selected.resetRequestOutputHistory = true
	before, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(before) != 2 || len(before[0].history) != 8 {
		t.Fatal("load original email/phone output histories", err)
	}
	selected.phoneResetRequestOutputHistory = true
	if got, err := features.UserAnonymizationPhoneResetRequestOutputs(); got != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retaining phone request output history activated dispatch")
	}
	after, err := stores.userAnonymizationPhoneResetRequestOutputMigrationCatalog(ctx, before)
	if err != nil || len(after) != 4 || !slices.Equal(after[0].history, before[0].history) || !slices.Equal(after[1].history, before[1].history) {
		t.Fatal("phone request selection changed original installed history", err)
	}
	if after[2].namespace != UserAnonymizationPhoneResetRequestOriginIndexNamespace || !after[2].nativeOnly || !after[2].nativeAfterReference ||
		len(after[2].history) != 1 || after[2].history[0].TransactionMode() != migrations.TransactionModeNone ||
		after[3].namespace != UserAnonymizationPhoneResetRequestOutputMigrationNamespace || !after[3].nativeOnly || !after[3].nativeAfterReference {
		t.Fatal("phone request index and output guard lost separate native installation order")
	}
	index, err := stores.UserAnonymizationPhoneResetRequestOriginMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	indexSteps, err := index.Load(ctx)
	if err != nil || !slices.Equal(indexSteps, after[2].history) {
		t.Fatal("operator index source differs from readiness history", err)
	}
	guard, err := stores.UserAnonymizationPhoneResetRequestOutputMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	guardSteps, err := guard.Load(ctx)
	if err != nil || len(guardSteps) != 2 || !slices.Equal(guardSteps, after[3].history) {
		t.Fatal("operator output source differs from readiness history", err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		value := UserAnonymizationPhoneResetRequestOutputSweepResult{NextAfter: "sensitive", Drained: true, Disposed: 1}
		if fmt.Sprintf(format, value) != "reference.UserAnonymizationPhoneResetRequestOutputSweepResult(redacted)" {
			t.Fatal("phone request sweep diagnostics exposed its command cursor")
		}
	}
}

func TestUserAnonymizationPhoneResetRequestOutputRequiresNativeSelection(t *testing.T) {
	for _, selected := range []UserAnonymizationConfiguration{
		{EnablePhonePasswordResetRequestOutputSweep: true},
		{RetainPhonePasswordResetRequestOutputSweepHistory: true},
	} {
		config := StoreConfiguration{UserAnonymization: &selected}
		if err := validatePhoneResetRequestOutputSelection(config); !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("phone request output history accepted no original native recovery owner", err)
		}
		config.PhonePasswordReset = &PhonePasswordResetConfiguration{}
		if err := validatePhoneResetRequestOutputSelection(config); err != nil {
			t.Fatal("explicit native recovery selection was not retained", err)
		}
	}
}
