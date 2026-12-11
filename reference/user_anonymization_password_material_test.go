package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizationPasswordMaterialSelection(t *testing.T) {
	var unavailable identity.UnavailableError
	n := &userAnonymizationState{}
	s := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: n}}}
	features := FeatureSet{state: s.state}
	if history, err := s.userAnonymizationPasswordMaterialMigrationCatalog(t.Context(), nil); err != nil || len(history) != 0 {
		t.Fatal("default graph changed the existing verifier schema", err)
	}

	n.passwordMaterialHistory = passwordMaterialPrepare
	prepare, err := s.userAnonymizationPasswordMaterialMigrationCatalog(t.Context(), nil)
	if err != nil || len(prepare) != 1 || len(prepare[0].history) != 2 || prepare[0].activationBoundary != 0 {
		t.Fatal("preparation must install and validate while retaining the original verifier constraint", err)
	}
	n.passwordMaterialHistory = passwordMaterialCutover
	cutover, err := s.userAnonymizationPasswordMaterialMigrationCatalog(t.Context(), nil)
	if err != nil || len(cutover) != 1 || len(cutover[0].history) != 3 || cutover[0].namespace != prepare[0].namespace ||
		cutover[0].history[0] != prepare[0].history[0] || cutover[0].history[1] != prepare[0].history[1] ||
		cutover[0].activationBoundary != cutover[0].history[2].Version() {
		t.Fatal("cutover must reuse both original steps and require a separate plan", err)
	}
	if worker, err := features.UserAnonymizationPasswordMaterial(); worker != nil || !errors.As(err, &unavailable) {
		t.Fatal("selecting or retaining schema must not enable current verifier erasure")
	}
}

func TestUserAnonymizationPasswordMaterialRejectsCombinedPreparationAndCutover(t *testing.T) {
	for _, config := range []UserAnonymizationConfiguration{
		{PreparePasswordMaterialErasureHistory: true, EnablePasswordMaterialErasure: true},
		{PreparePasswordMaterialErasureHistory: true, RetainPasswordMaterialErasureHistory: true},
	} {
		var invalid identity.InvalidInputError
		if err := validateUserAnonymizationSelection(StoreConfiguration{UserAnonymization: &config}); !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_password_material_history" {
			t.Fatal("combined prepare/cutover selection did not fail before graph composition", err)
		}
	}
}
