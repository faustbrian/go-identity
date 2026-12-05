package reference

import "testing"

func TestUserAnonymizationSessionCompletionIsOptIn(t *testing.T) {
	if worker, err := (FeatureSet{}).UserAnonymizationSessionCompletion(); worker != nil || err == nil {
		t.Fatal("an absent Reference graph must not expose the completion worker")
	}
	s := &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{}}}
	if worker, err := (FeatureSet{state: s}).UserAnonymizationSessionCompletion(); worker != nil || err == nil {
		t.Fatal("native anonymization must not implicitly expose session completion")
	}
	config := &UserAnonymizationConfiguration{
		SessionCompletion:         &UserAnonymizationSessionCompletionConfig{},
		EnableSessionPayloadSweep: true, EnableAccountMemberSweep: true, EnableLastLoginMethodSweep: true,
		EnableUpdateSnapshotSweep: true, EnableRotationSnapshotSweep: true, EnableOrganizationSelectionSweep: true,
		EnableSSORecoverySessionSweep: true,
	}
	if err := validateUserAnonymizationSessionCompletion(config); err == nil {
		t.Fatal("completion must not accept a missing browser-data cleanup owner")
	}
	config.EnableSSOPreAuthSweep = true
	if err := validateUserAnonymizationSessionCompletion(config); err != nil {
		t.Fatal("the declared cleanup graph must satisfy completion selection", err)
	}
}
