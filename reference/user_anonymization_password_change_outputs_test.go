package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizationPasswordChangeOutputSelection(t *testing.T) {
	var unavailable identity.UnavailableError
	var worker *UserAnonymizationPasswordChangeOutputWorker
	got, err := worker.Sweep(t.Context(), kernel.UserAnonymizeCascadeScope{}, "", 1)
	if got != (UserAnonymizationPasswordChangeOutputSweepResult{}) || !errors.As(err, &unavailable) {
		t.Fatal("nil worker did not fail closed")
	}
	s := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{}}}}
	if source, err := s.UserAnonymizationPasswordChangeOutputMigrationSource(); source != nil || !errors.As(err, &unavailable) {
		t.Fatal("default graph offered cleanup migrations")
	}
	if history, err := s.userAnonymizationPasswordChangeOutputMigrationCatalog(t.Context(), nil); err != nil || len(history) != 0 {
		t.Fatal("default graph added cleanup histories", err)
	}
	s.state.features.userAnonymization.passwordChangeOutputHistory = true
	if worker, err := (FeatureSet{state: s.state}).UserAnonymizationPasswordChangeOutputs(); worker != nil || !errors.As(err, &unavailable) {
		t.Fatal("retaining cleanup history enabled the worker")
	}
	source, err := s.UserAnonymizationPasswordChangeOutputMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != 1 || steps[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatalf("expected only the native concurrent index: steps=%d err=%v", len(steps), err)
	}
	history, err := s.userAnonymizationPasswordChangeOutputMigrationCatalog(t.Context(), nil)
	if err != nil || len(history) != 2 || len(history[0].history) != 4 || !history[1].nativeOnly ||
		!history[1].nativeAfterReference || history[1].namespace != UserAnonymizationPasswordChangeOutputIndexNamespace ||
		len(history[1].history) != 1 || history[1].history[0] != steps[0] {
		t.Fatal("retention must keep the transactional guards and the exact separate native index", err)
	}
}
