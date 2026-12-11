package reference

import (
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizationPasswordResetCompletionOutputSelection(t *testing.T) {
	ctx := t.Context()
	var worker *UserAnonymizationPasswordResetCompletionOutputWorker
	if got, err := worker.Sweep(ctx, kernel.UserAnonymizeCascadeScope{}, "", 1); got != (UserAnonymizationPasswordResetCompletionOutputSweepResult{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("nil worker did not fail closed")
	}
	selected := &userAnonymizationState{}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: selected}}}
	features := FeatureSet{state: stores.state}
	if source, err := stores.UserAnonymizationPasswordResetCompletionOutputMigrationSource(); source != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default graph offered reset disposition schema")
	}
	selected.passwordChangeOutputHistory = true
	change, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(change) != 2 || len(change[0].history) != 4 {
		t.Fatal("read unchanged transactional prefix and password-change index", err)
	}
	selected.passwordChangeOutputHistory = false
	selected.passwordResetOutputHistory = true
	if worker, err := features.UserAnonymizationPasswordResetCompletionOutputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("retaining reset schema activated dispatch")
	}
	source, err := stores.UserAnonymizationPasswordResetCompletionOutputMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	index, err := source.Load(ctx)
	if err != nil || len(index) != 1 || index[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("expected only the selected concurrent reset index", err)
	}
	reset, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(reset) != 2 || len(reset[0].history) != 6 || !slices.Equal(reset[0].history[:4], change[0].history) ||
		reset[1].namespace != UserAnonymizationPasswordResetCompletionOutputIndexNamespace || !reset[1].nativeOnly || !reset[1].nativeAfterReference ||
		!slices.Equal(reset[1].history, index) {
		t.Fatal("reset-only selection changed retained output bytes or pulled in the separate change index", err)
	}
	selected.passwordChangeOutputHistory = true
	combined, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(combined) != 3 || !slices.Equal(combined[0].history, reset[0].history) ||
		combined[1].namespace != change[1].namespace || !slices.Equal(combined[1].history, change[1].history) ||
		combined[2].namespace != reset[1].namespace || !slices.Equal(combined[2].history, reset[1].history) {
		t.Fatal("selecting both origin indexes changed either independently installed history", err)
	}
}
