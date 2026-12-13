package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPasswordChangeAbortedCustodyHistoryRefusesUnselectedAndIncompleteGraphs(t *testing.T) {
	var unavailable identity.UnavailableError
	s := StoreSet{state: &storeState{features: &featureState{
		composed: true, userAnonymization: &userAnonymizationState{},
	}}}
	source, err := s.UserAnonymizationPasswordChangeAbortedCustodyMigrationSource(t.Context())
	if source != nil || !errors.As(err, &unavailable) {
		t.Fatal("default graph offered the aborted custody eraser migrations")
	}
	s.state.features.userAnonymization.passwordChangeAbortedCustodyHistory = true
	worker, err := (FeatureSet{state: s.state}).UserAnonymizationPasswordChangeAbortedCustody()
	if worker != nil || !errors.As(err, &unavailable) {
		t.Fatal("retained migration history enabled exact erasure")
	}

	var invalid identity.InvalidInputError
	if got, err := appendPasswordChangeAbortedCustodyHistory(t.Context(), nil); got != nil || !errors.As(err, &invalid) {
		t.Fatal("aborted custody history composed without original native predecessors")
	}
}
