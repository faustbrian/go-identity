package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestTOTPProvisioningOutputCleanupRequiresNativeOwners(t *testing.T) {
	for _, selected := range []TOTPProvisioningOutputCleanupConfiguration{
		{}, {Enable: true}, {UseInstalledHistory: true}, {Enable: true, UseInstalledHistory: true},
	} {
		for _, config := range []StoreConfiguration{
			{},
			{UserAnonymization: &UserAnonymizationConfiguration{}},
			{MFAEnrollment: &MFAEnrollmentConfiguration{}},
		} {
			stores, err := ComposeStoresWithTOTPProvisioningOutputCleanup(config, ReferenceDependencies{}, selected)
			input, invalid := errors.AsType[identity.InvalidInputError](err)
			if stores.state != nil || !invalid || input.Field != "reference_user_anonymization_totp_provisioning_output" {
				t.Fatal("URI cleanup accepted missing anonymization or native TOTP owner", err)
			}
		}
	}
}

func TestTOTPProvisioningOutputCleanupSelectionFailsClosed(t *testing.T) {
	for _, fixture := range []struct {
		name  string
		state *storeState
	}{
		{"nil graph", nil},
		{"absent features", &storeState{}},
		{"uncomposed features", &storeState{features: &featureState{}}},
		{"absent anonymization", &storeState{features: &featureState{composed: true}}},
		{"default profile", &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{}}}},
		{"retained managed history", &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{totpProvisioningOutputCleanup: &TOTPProvisioningOutputCleanupConfiguration{}}}}},
		{"retained installed history", &storeState{features: &featureState{composed: true, userAnonymization: &userAnonymizationState{totpProvisioningOutputCleanup: &TOTPProvisioningOutputCleanupConfiguration{UseInstalledHistory: true}}}}},
		{"closed enabled graph", &storeState{closed: true, features: &featureState{composed: true, userAnonymization: &userAnonymizationState{totpProvisioningOutputCleanup: &TOTPProvisioningOutputCleanupConfiguration{Enable: true}}}}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			worker, err := (FeatureSet{state: fixture.state}).UserAnonymizationTOTPProvisioningOutputs()
			if worker != nil || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("inactive URI cleanup profile exposed a worker", err)
			}
		})
	}
}

func TestTOTPProvisioningOutputCleanupWorkerRetainsSelectionAndLifetime(t *testing.T) {
	ctx := t.Context()
	scope := kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a"}
	page := mfapg.UserAnonymizeTOTPURIOutputPage{Limit: 1}
	for _, worker := range []*UserAnonymizationTOTPProvisioningOutputWorker{nil, {}} {
		result, err := worker.Sweep(ctx, scope, page)
		if result != (mfapg.UserAnonymizeTOTPURIOutputPageResult{}) || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("nil or unbound URI cleanup worker returned progress", result, err)
		}
	}
	for _, installed := range []bool{false, true} {
		lifetime, cancel := context.WithCancel(ctx)
		defer cancel()
		selected := &userAnonymizationState{totpProvisioningOutputCleanup: &TOTPProvisioningOutputCleanupConfiguration{Enable: true, UseInstalledHistory: installed}}
		state := &storeState{lifetime: lifetime, cancel: cancel, tenants: map[string]*tenantRecovery{"tenant-a": {}},
			features: &featureState{composed: true, ready: true, timeout: time.Second, userAnonymization: selected}}
		worker, err := (FeatureSet{state: state}).UserAnonymizationTOTPProvisioningOutputs()
		if err != nil || worker == nil {
			t.Fatal("enabled URI cleanup profile did not expose its explicit Go worker", err)
		}
		// A captured handle must recheck the selected profile before any
		// transaction. This graph has no pool; entering storage would panic.
		selected.totpProvisioningOutputCleanup.Enable = false
		result, err := worker.Sweep(ctx, scope, page)
		if result != (mfapg.UserAnonymizeTOTPURIOutputPageResult{}) || !errors.As(err, new(identity.UnavailableError)) || state.active != 0 {
			t.Fatal("retained URI cleanup history admitted dispatch or leaked graph admission", result, err)
		}
		selected.totpProvisioningOutputCleanup.Enable = true
		if result, err := worker.Sweep(ctx, kernel.UserAnonymizeCascadeScope{TenantID: "foreign-tenant"}, page); result != (mfapg.UserAnonymizeTOTPURIOutputPageResult{}) || !errors.As(err, new(identity.UnavailableError)) || state.active != 0 {
			t.Fatal("URI cleanup worker admitted a foreign graph tenant", result, err)
		}
		state.closed = true
		cancel()
		result, err = worker.Sweep(ctx, scope, page)
		if result != (mfapg.UserAnonymizeTOTPURIOutputPageResult{}) || !errors.As(err, new(identity.UnavailableError)) || state.active != 0 {
			t.Fatal("captured URI cleanup worker survived closed graph lifetime", result, err)
		}
	}
}
