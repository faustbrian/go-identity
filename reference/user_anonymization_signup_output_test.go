package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizationSignupOutputSelection(t *testing.T) {
	var unavailable identity.UnavailableError
	var worker *UserAnonymizationSignupOutputWorker
	if got, err := worker.Erase(t.Context(), kernel.UserAnonymizeCascadeScope{}); got != (kernel.UserAnonymizeSignupOutputResult{}) || !errors.As(err, &unavailable) {
		t.Fatal("nil worker did not fail closed")
	}
	s := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{signupOutputHistory: true}}}}
	if worker, err := (FeatureSet{state: s.state}).UserAnonymizationSignupOutput(); worker != nil || !errors.As(err, &unavailable) {
		t.Fatal("retaining cleanup history enabled signup-output dispatch")
	}
	if source, err := s.UserAnonymizationPasswordChangeOutputMigrationSource(); source != nil || !errors.As(err, &unavailable) {
		t.Fatal("signup cleanup required the password-change discovery index")
	}
	signup, err := s.userAnonymizationPasswordChangeOutputMigrationCatalog(t.Context(), nil)
	if err != nil || len(signup) != 1 || len(signup[0].history) != 2 || signup[0].nativeOnly {
		t.Fatal("signup cleanup must retain only its transactional prefix", err)
	}
	s.state.features.userAnonymization.passwordChangeOutputHistory = true
	withChange, err := s.userAnonymizationPasswordChangeOutputMigrationCatalog(t.Context(), nil)
	if err != nil || len(withChange) != 2 || len(withChange[0].history) != 4 || signup[0].namespace != withChange[0].namespace ||
		signup[0].history[0] != withChange[0].history[0] || signup[0].history[1] != withChange[0].history[1] {
		t.Fatal("adding password-change cleanup must retain the exact signup prefix", err)
	}
}
