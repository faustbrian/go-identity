package reference

import (
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestUserAnonymizationSessionCacheAcknowledgementRequiresWorker(t *testing.T) {
	var worker *UserAnonymizationSessionCacheWorker
	if got, err := worker.Acknowledge(t.Context(), kernel.UserAnonymizeCascadeScope{}); err == nil || got != (sessionpg.SessionCacheAnonymizationCompletionResult{}) {
		t.Fatal("an absent worker cannot acknowledge cache invalidation")
	}
	if got, err := worker.AcknowledgementStatus(t.Context(), kernel.UserAnonymizeCascadeScope{}); err == nil || got.Valid() {
		t.Fatal("an absent worker cannot disclose retained evidence")
	}
	if got, err := worker.ApplyToOwner(t.Context(), kernel.UserAnonymizeCascadeScope{}); err == nil || got != (kernel.AppliedUserAnonymizeSession{}) {
		t.Fatal("an absent worker cannot apply cache evidence")
	}
	if got, err := worker.ApplicationStatus(t.Context(), kernel.UserAnonymizeCascadeScope{}); err == nil || got != (kernel.AppliedUserAnonymizeSession{}) {
		t.Fatal("an absent worker cannot disclose an owner application")
	}
}

func TestUserAnonymizationSessionCacheInvalidationIsOptIn(t *testing.T) {
	if got, err := (FeatureSet{}).UserAnonymizationSessionCacheInvalidation(); err == nil || got != nil {
		t.Fatal("an absent Reference graph must not expose the worker")
	}
	s := &storeState{features: &featureState{composed: true, session: &sessionState{cache: &sessionCacheState{}}, userAnonymization: &userAnonymizationState{}}}
	if got, err := (FeatureSet{state: s}).UserAnonymizationSessionCacheInvalidation(); err == nil || got != nil {
		t.Fatal("a selected ordinary cache does not implicitly opt into anonymization invalidation")
	}
}
