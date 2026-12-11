package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizationPasswordChangeInputSelection(t *testing.T) {
	var unavailable identity.UnavailableError
	var worker *UserAnonymizationPasswordChangeInputWorker
	if got, err := worker.Sweep(t.Context(), kernel.UserAnonymizeCascadeScope{}, "", 1); got != (UserAnonymizationPasswordChangeInputSweepResult{}) || !errors.As(err, &unavailable) {
		t.Fatal("nil input worker did not fail closed")
	}
	n := &userAnonymizationState{}
	s := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: n}}}
	if source, err := s.UserAnonymizationPasswordChangeInputMigrationSource(); source != nil || !errors.As(err, &unavailable) {
		t.Fatal("default graph offered input migrations")
	}
	n.passwordChangeInputHistory = true
	if got, err := (FeatureSet{state: s.state}).UserAnonymizationPasswordChangeInputs(); got != nil || !errors.As(err, &unavailable) {
		t.Fatal("retaining change input history enabled dispatch")
	}
	if source, err := s.UserAnonymizationPasswordChangeOutputMigrationSource(); source != nil || !errors.As(err, &unavailable) {
		t.Fatal("retaining input history selected output migration history")
	}
	if _, err := s.UserAnonymizationPasswordChangeInputMigrationSource(); err != nil {
		t.Fatal("retained input history did not select the origin index", err)
	}
	inputOnly, err := s.userAnonymizationPasswordChangeInputMigrationCatalog(t.Context(), nil)
	if err != nil || len(inputOnly) != 1 || len(inputOnly[0].history) != 3 || inputOnly[0].nativeOnly {
		t.Fatal("input disposition did not use only one additive transactional history", err)
	}
	inputOnly, err = s.userAnonymizationPasswordChangeOriginMigrationCatalog(t.Context(), inputOnly)
	if err != nil || len(inputOnly) != 2 || !inputOnly[1].nativeOnly || !inputOnly[1].nativeAfterReference ||
		inputOnly[1].namespace != UserAnonymizationPasswordChangeInputIndexNamespace || len(inputOnly[1].history) != 1 ||
		inputOnly[1].history[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("input disposition did not retain the single shared native index", err)
	}
}
