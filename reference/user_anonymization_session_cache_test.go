package reference

import "testing"

func TestUserAnonymizationSessionCacheInvalidationIsOptIn(t *testing.T) {
	if got, err := (FeatureSet{}).UserAnonymizationSessionCacheInvalidation(); err == nil || got != nil {
		t.Fatal("an absent Reference graph must not expose the worker")
	}
	s := &storeState{features: &featureState{composed: true, session: &sessionState{cache: &sessionCacheState{}}, userAnonymization: &userAnonymizationState{}}}
	if got, err := (FeatureSet{state: s}).UserAnonymizationSessionCacheInvalidation(); err == nil || got != nil {
		t.Fatal("a selected ordinary cache does not implicitly opt into anonymization invalidation")
	}
}
