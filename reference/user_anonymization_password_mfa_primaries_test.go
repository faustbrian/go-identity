package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizationPasswordMFAPrimaryRollout(t *testing.T) {
	var unavailable identity.UnavailableError
	n := &userAnonymizationState{}
	s := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: n}}}
	f := FeatureSet{state: s.state}
	if catalog, err := s.userAnonymizationPasswordMFAPrimaryMigrationCatalog(t.Context(), nil); err != nil || len(catalog) != 0 {
		t.Fatal("default composition must add no MFA retention schema", err)
	}
	n.passwordMFAPrimaryHistory = passwordMFAPrimaryPrepare
	prepare, err := s.userAnonymizationPasswordMFAPrimaryMigrationCatalog(t.Context(), nil)
	if err != nil || len(prepare) != 1 || len(prepare[0].history) != 2 || prepare[0].activationBoundary != 0 {
		t.Fatal("preparation must install and validate while leaving the payload nonnullable", err)
	}
	if index, err := s.UserAnonymizationPasswordMFAPrimaryOriginMigrationSource(); index != nil || !errors.As(err, &unavailable) {
		t.Fatal("preparation must not expose the concurrent index", err)
	}
	n.passwordMFAPrimaryHistory = passwordMFAPrimaryCutover
	active, err := s.userAnonymizationPasswordMFAPrimaryMigrationCatalog(t.Context(), nil)
	if err != nil || len(active) != 2 || len(active[0].history) != 3 || active[0].namespace != prepare[0].namespace ||
		active[0].history[0] != prepare[0].history[0] || active[0].history[1] != prepare[0].history[1] ||
		active[0].activationBoundary != active[0].history[2].Version() || !active[1].nativeOnly || !active[1].nativeAfterReference {
		t.Fatal("cutover must retain preparation and leave the index to the separate native runner", err)
	}
	source, err := s.UserAnonymizationPasswordMFAPrimaryOriginMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	index, err := source.Load(t.Context())
	if err != nil || len(index) != 1 || len(active[1].history) != 1 || index[0] != active[1].history[0] || index[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("native source must expose exactly the selected concurrent index", err)
	}
	if worker, err := f.UserAnonymizationPasswordMFAPrimaries(); worker != nil || !errors.As(err, &unavailable) {
		t.Fatal("retained schema alone must not expose cleanup", err)
	}
}

func TestUserAnonymizationPasswordMFAPrimaryRejectsMixedRollout(t *testing.T) {
	for _, selection := range []UserAnonymizationConfiguration{
		{PreparePasswordMFAPrimarySweepHistory: true, EnablePasswordMFAPrimarySweep: true},
		{PreparePasswordMFAPrimarySweepHistory: true, RetainPasswordMFAPrimarySweepHistory: true},
	} {
		var invalid identity.InvalidInputError
		if err := validateUserAnonymizationSelection(StoreConfiguration{UserAnonymization: &selection}); !errors.As(err, &invalid) ||
			invalid.Field != "reference_user_anonymization_password_mfa_primary_history" {
			t.Fatal("mixed rollout must fail before any graph work", err)
		}
	}
}
