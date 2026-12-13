package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
)

func TestTOTPStepUpOutputCleanupRequiresNativeProducerAndAdmission(t *testing.T) {
	activeStepUp := &MFAEnrollmentConfiguration{ActiveStepUp: &mfapg.TOTPActiveStepUpConfig{}}
	for _, test := range []struct {
		name   string
		config StoreConfiguration
	}{
		{"missing native MFA", StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{}}},
		{"enrollment is not authenticated step-up", StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{}, MFAEnrollment: &MFAEnrollmentConfiguration{}}},
		{"missing anonymization", StoreConfiguration{MFAEnrollment: activeStepUp}},
	} {
		t.Run(test.name, func(t *testing.T) {
			stores, err := ComposeStoresWithTOTPStepUpOutputCleanup(test.config, ReferenceDependencies{}, TOTPStepUpOutputCleanupConfiguration{Enable: true})
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if stores.state != nil || !ok || invalid.Field != "reference_user_anonymization_totp_stepup_output" {
				t.Fatal("selected step-up cleanup accepted missing source or admission", err)
			}
		})
	}
}

func TestTOTPStepUpOutputCleanupDefaultGraphHasNoWorker(t *testing.T) {
	state := &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{}}}
	worker, err := (FeatureSet{state: state}).UserAnonymizationTOTPStepUpOutputs()
	if worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default graph exposed step-up output cleanup", err)
	}
}
