package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizationSignupInputSelection(t *testing.T) {
	var unavailable identity.UnavailableError
	var missing *UserAnonymizationSignupInputWorker
	if got, err := missing.Erase(t.Context(), kernel.UserAnonymizeCascadeScope{}); got != (kernel.UserAnonymizeSignupInputResult{}) || !errors.As(err, &unavailable) {
		t.Fatal("nil worker did not fail closed")
	}
	for _, config := range []*UserAnonymizationConfiguration{
		{EnableSignupInputErasure: true},
		{RetainSignupInputErasureHistory: true},
	} {
		var invalid identity.InvalidInputError
		if err := validateUserAnonymizationSelection(StoreConfiguration{UserAnonymization: config}); !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_signup_input" {
			t.Fatal("signup input history accepted without native recovery owner", err)
		}
	}
	state := &userAnonymizationState{}
	graph := &featureState{composed: true, passwordSignup: &passwordpg.SignupService{}, userAnonymization: state}
	stores := StoreSet{state: &storeState{features: graph}}
	features := FeatureSet{state: stores.state}
	state.signupInputHistory = true
	if worker, err := features.UserAnonymizationSignupInput(); worker != nil || !errors.As(err, &unavailable) {
		t.Fatal("retaining cleanup history enabled signup-input dispatch")
	}
	if source, err := stores.UserAnonymizationPasswordChangeInputMigrationSource(); source != nil || !errors.As(err, &unavailable) {
		t.Fatal("signup-only cleanup selected the password-change origin index")
	}
	withSignup, err := stores.userAnonymizationPasswordChangeInputMigrationCatalog(t.Context(), nil)
	if err != nil || len(withSignup) != 1 || len(withSignup[0].history) != 4 {
		t.Fatal("signup input history did not append one step to the shared namespace", err)
	}
	state.signupInputHistory = false
	state.passwordChangeInputHistory = true
	prior, err := stores.userAnonymizationPasswordChangeInputMigrationCatalog(t.Context(), nil)
	if err != nil || len(prior) != 1 || len(prior[0].history) != 3 || prior[0].namespace != withSignup[0].namespace {
		t.Fatal("password-change input history changed", err)
	}
	for i, old := range prior[0].history {
		if old != withSignup[0].history[i] {
			t.Fatal("existing migration step changed", i)
		}
	}
	state.signupInputEnabled = true
	if worker, err := features.UserAnonymizationSignupInput(); worker == nil || err != nil {
		t.Fatal("explicit signup input worker was not selected", err)
	}
	graph.passwordSignup = nil
	if worker, err := features.UserAnonymizationSignupInput(); worker != nil || !errors.As(err, &unavailable) {
		t.Fatal("worker was exposed without the native password owner")
	}
}
