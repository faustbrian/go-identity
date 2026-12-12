package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizationPasswordSigninRecordSelection(t *testing.T) {
	var unavailable identity.UnavailableError
	n := &userAnonymizationState{}
	s := StoreSet{state: &storeState{features: &featureState{composed: true, userAnonymization: n}}}
	features := FeatureSet{state: s.state}
	if history, err := s.userAnonymizationPasswordSigninRecordMigrationCatalog(t.Context(), nil); err != nil || len(history) != 0 {
		t.Fatal("default graph changed the existing signed-proof history", err)
	}
	n.passwordSigninRecordHistory = passwordSigninRecordPrepare
	prepare, err := s.userAnonymizationPasswordSigninRecordMigrationCatalog(t.Context(), nil)
	if err != nil || len(prepare) != 1 || len(prepare[0].history) != 2 || prepare[0].activationBoundary != 0 {
		t.Fatal("prepare must retain the original nonnullable sign-in payload", err)
	}
	if source, err := s.UserAnonymizationPasswordSigninRecordOriginMigrationSource(); source != nil || !errors.As(err, &unavailable) {
		t.Fatal("preparation admitted the native-only index before cutover selection", err)
	}
	n.passwordSigninRecordHistory = passwordSigninRecordCutover
	cutover, err := s.userAnonymizationPasswordSigninRecordMigrationCatalog(t.Context(), nil)
	if err != nil || len(cutover) != 2 || len(cutover[0].history) != 3 || cutover[0].namespace != prepare[0].namespace ||
		cutover[0].history[0] != prepare[0].history[0] || cutover[0].history[1] != prepare[0].history[1] ||
		cutover[0].activationBoundary != cutover[0].history[2].Version() || !cutover[1].nativeOnly || !cutover[1].nativeAfterReference {
		t.Fatal("cutover must retain expansion and expose the concurrent index to its native owner", err)
	}
	source, err := s.UserAnonymizationPasswordSigninRecordOriginMigrationSource()
	if err != nil {
		t.Fatal("cutover must expose the separate index source", err)
	}
	index, err := source.Load(t.Context())
	if err != nil || len(index) != 1 || len(cutover[1].history) != 1 || index[0] != cutover[1].history[0] || index[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("native index source does not match the selected history", err)
	}
	if worker, err := features.UserAnonymizationPasswordSigninRecords(); worker != nil || !errors.As(err, &unavailable) {
		t.Fatal("retaining the cutover did not leave the worker disabled", err)
	}
}

func TestUserAnonymizationPasswordSigninRecordRejectsCombinedPreparationAndCutover(t *testing.T) {
	for _, config := range []UserAnonymizationConfiguration{
		{PreparePasswordSigninRecordSweepHistory: true, EnablePasswordSigninRecordSweep: true},
		{PreparePasswordSigninRecordSweepHistory: true, RetainPasswordSigninRecordSweepHistory: true},
	} {
		var invalid identity.InvalidInputError
		if err := validateUserAnonymizationSelection(StoreConfiguration{UserAnonymization: &config}); !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_password_signin_record_history" {
			t.Fatal("combined prepare/cutover selection did not fail before graph composition", err)
		}
	}
}
