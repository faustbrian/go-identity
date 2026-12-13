package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestTrustedDeviceOutputCleanupRequiresNativeIssuanceSelection(t *testing.T) {
	for _, selected := range []TrustedDeviceOutputCleanupConfiguration{
		{}, {Enable: true}, {UseInstalledHistory: true}, {Enable: true, UseInstalledHistory: true},
	} {
		for _, current := range []StoreConfiguration{
			{},
			{UserAnonymization: &UserAnonymizationConfiguration{}},
			{PasswordSignin: &PasswordSigninConfiguration{TrustedDevice: &PasswordTOTPTrustedDeviceConfiguration{}}},
			{UserAnonymization: &UserAnonymizationConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}},
		} {
			stores, err := ComposeStoresWithTrustedDeviceOutputCleanup(current, ReferenceDependencies{}, selected)
			var invalid identity.InvalidInputError
			if stores.state != nil || !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_trusted_device_outputs" {
				t.Fatal("trusted-device disposal accepted missing original privacy or issuance owners", err)
			}
		}
	}
}

func TestUserAnonymizationTrustedDeviceOutputsFailClosed(t *testing.T) {
	var unavailable identity.UnavailableError
	for _, features := range []FeatureSet{
		{},
		{state: &storeState{}},
		{state: &storeState{features: &featureState{composed: true}}},
		{state: &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{}}}},
		{state: &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{
			trustedDeviceOutputCleanup: &TrustedDeviceOutputCleanupConfiguration{},
		}}}},
		{state: &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{
			trustedDeviceOutputCleanup: &TrustedDeviceOutputCleanupConfiguration{UseInstalledHistory: true},
		}}}},
		{state: &storeState{features: &featureState{userAnonymization: &userAnonymizationState{
			trustedDeviceOutputCleanup: &TrustedDeviceOutputCleanupConfiguration{Enable: true},
		}}}},
		{state: &storeState{closed: true, features: &featureState{composed: true, userAnonymization: &userAnonymizationState{
			trustedDeviceOutputCleanup: &TrustedDeviceOutputCleanupConfiguration{Enable: true},
		}}}},
	} {
		if worker, err := features.UserAnonymizationTrustedDeviceOutputs(); worker != nil || !errors.As(err, &unavailable) {
			t.Fatal("nil, default, retained, uncomposed or closed graph exposed trusted-device disposal", err)
		}
	}
	for _, worker := range []*UserAnonymizationTrustedDeviceOutputWorker{nil, &UserAnonymizationTrustedDeviceOutputWorker{}} {
		result, err := worker.Sweep(t.Context(), kernel.UserAnonymizeCascadeScope{}, mfapg.UserAnonymizeTrustedDevicePage{Limit: 1})
		if result != (mfapg.UserAnonymizeTrustedDevicePageResult{}) || !errors.As(err, &unavailable) {
			t.Fatal("nil or zero trusted-device worker returned progress", err)
		}
	}
}

func TestUserAnonymizationTrustedDeviceOutputHandleKeepsGraphLifetime(t *testing.T) {
	state := &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{
		trustedDeviceOutputCleanup: &TrustedDeviceOutputCleanupConfiguration{Enable: true},
	}}}
	features := FeatureSet{state: state}
	worker, err := features.UserAnonymizationTrustedDeviceOutputs()
	if err != nil || worker == nil {
		t.Fatal("selected composed graph did not expose its bounded Go worker", err)
	}
	state.closed = true
	var unavailable identity.UnavailableError
	if retained, err := features.UserAnonymizationTrustedDeviceOutputs(); retained != nil || !errors.As(err, &unavailable) {
		t.Fatal("closed graph exposed a new trusted-device worker", err)
	}
	result, err := worker.Sweep(t.Context(), kernel.UserAnonymizeCascadeScope{}, mfapg.UserAnonymizeTrustedDevicePage{Limit: 1})
	if result != (mfapg.UserAnonymizeTrustedDevicePageResult{}) || !errors.As(err, &unavailable) {
		t.Fatal("previously retained worker escaped the graph's shutdown boundary", err)
	}
}
