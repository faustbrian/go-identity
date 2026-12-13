package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestMFAOTPInputCleanupRequiresNativeOTPAndAnonymization(t *testing.T) {
	for _, policy := range []MFAOTPInputCleanupConfiguration{{}, {Enable: true}, {UseInstalledHistory: true}} {
		stores, err := ComposeStoresWithMFAOTPInputCleanup(StoreConfiguration{
			UserAnonymization: &UserAnonymizationConfiguration{},
		}, ReferenceDependencies{}, policy)
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if stores.state != nil || !ok || invalid.Field != "reference_user_anonymization_mfa_otp_input" {
			t.Fatal("OTP input cleanup selected without its original password OTP producer", err)
		}
	}
}

func TestMFAOTPInputWorkerIsNotDispatchedFromDefaultRetainedOrClosedGraph(t *testing.T) {
	for _, test := range []struct {
		name   string
		closed bool
		config *MFAOTPInputCleanupConfiguration
	}{
		{name: "default"},
		{name: "retained managed", config: &MFAOTPInputCleanupConfiguration{}},
		{name: "retained installed", config: &MFAOTPInputCleanupConfiguration{UseInstalledHistory: true}},
		{name: "closed", closed: true, config: &MFAOTPInputCleanupConfiguration{Enable: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			native := &userAnonymizationState{}
			if test.config != nil {
				native.mfaOTPInputCleanup = &mfaOTPInputCleanupState{config: *test.config}
			}
			features := FeatureSet{state: &storeState{closed: test.closed, features: &featureState{composed: true, userAnonymization: native}}}
			worker, err := features.UserAnonymizationMFAOTPInputs()
			if worker != nil || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("unselected or closed OTP input cleanup exposed a worker", err)
			}
		})
	}
}
