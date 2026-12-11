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

func TestUserAnonymizationPhoneResetCompletionOutputSelection(t *testing.T) {
	ctx := t.Context()
	var unavailable identity.UnavailableError
	var worker *UserAnonymizationPhoneResetCompletionOutputWorker
	if got, err := worker.Sweep(ctx, kernel.UserAnonymizeCascadeScope{}, "", 1); got != (UserAnonymizationPasswordResetCompletionOutputSweepResult{}) || !errors.As(err, &unavailable) {
		t.Fatal("nil phone worker did not fail closed")
	}
	selected := &userAnonymizationState{passwordResetOutputHistory: true}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: selected}}}
	features := FeatureSet{state: stores.state}
	if source, err := stores.UserAnonymizationPhoneResetCompletionOutputMigrationSource(); source != nil || !errors.As(err, &unavailable) {
		t.Fatal("email-only history selected phone disposal storage")
	}
	email, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(email) != 2 || len(email[0].history) != 6 {
		t.Fatal("read unchanged email output history", err)
	}
	selected.passwordResetOutputHistory = false
	selected.phoneResetOutputHistory = true
	if w, err := features.UserAnonymizationPhoneResetCompletionOutputs(); w != nil || !errors.As(err, &unavailable) {
		t.Fatal("retaining phone history enabled disposal")
	}
	if source, err := stores.UserAnonymizationPasswordResetCompletionOutputMigrationSource(); source != nil || !errors.As(err, &unavailable) {
		t.Fatal("phone-only history selected the email origin index")
	}
	source, err := stores.UserAnonymizationPhoneResetCompletionOutputMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	index, err := source.Load(ctx)
	if err != nil || len(index) != 1 || index[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("expected only the selected concurrent phone index", err)
	}
	phone, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(phone) != 2 || len(phone[0].history) != 8 || !slices.Equal(phone[0].history[:6], email[0].history) ||
		phone[1].namespace != UserAnonymizationPhoneResetCompletionOutputIndexNamespace || !phone[1].nativeOnly || !phone[1].nativeAfterReference ||
		!slices.Equal(phone[1].history, index) {
		t.Fatal("phone-only selection changed retained output bytes or pulled in the separate email index", err)
	}
	selected.passwordResetOutputHistory = true
	combined, err := stores.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, nil)
	if err != nil || len(combined) != 3 || !slices.Equal(combined[0].history, phone[0].history) ||
		!slices.Equal(combined[1].history, email[1].history) || !slices.Equal(combined[2].history, phone[1].history) {
		t.Fatal("combined selection changed one of the independently installed histories", err)
	}
}
