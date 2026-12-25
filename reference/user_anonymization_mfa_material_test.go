package reference

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizationMFAMaterialRequiresNativeReaders(t *testing.T) {
	totp := &MFAEnrollmentConfiguration{ActiveStepUp: &mfapg.TOTPActiveStepUpConfig{}}
	otp := &MFAOTPEnrollmentConfiguration{ActiveStepUp: &MFAOTPActiveStepUpConfiguration{}}
	for _, selection := range []struct {
		config UserAnonymizationConfiguration
		field  string
	}{
		{UserAnonymizationConfiguration{EnableMFAMaterialCleanup: true}, "reference_user_anonymization_mfa_material"},
		{UserAnonymizationConfiguration{RetainMFAMaterialCleanupHistory: true}, "reference_user_anonymization_mfa_material_history"},
	} {
		for _, graph := range []StoreConfiguration{
			{MFAEnrollment: totp, MFAOTPEnrollment: &MFAOTPEnrollmentConfiguration{}},
			{MFAEnrollment: &MFAEnrollmentConfiguration{}, MFAOTPEnrollment: otp},
		} {
			graph.UserAnonymization = &selection.config
			err := validateUserAnonymizationSelection(graph)
			if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != selection.field {
				t.Fatal("material cleanup accepted a missing native proof reader", err)
			}
		}
	}
}

func TestUserAnonymizationMFACompletionRequiresMaterialCleanup(t *testing.T) {
	for _, selected := range []*UserAnonymizationConfiguration{
		{MFACompletion: &UserAnonymizationMFACompletionConfig{CurrentKeyVersion: 1}, EnableMFAContinuationScopeSweep: true},
		{MFACompletion: &UserAnonymizationMFACompletionConfig{CurrentKeyVersion: 1}, EnableMFAMaterialCleanup: true},
	} {
		state, err := composeUserAnonymizationMFACompletion(ReferenceDependencies{}, selected, time.Second, false)
		if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != "reference_user_anonymization_mfa_completion" || state != nil {
			t.Fatal("MFA completion was composed without every MFA eraser", err)
		}
	}
	if state, err := composeUserAnonymizationMFACompletion(ReferenceDependencies{}, &UserAnonymizationConfiguration{}, time.Second, false); err != nil || state != nil {
		t.Fatal("an unselected MFA completion was composed", err)
	}
	var worker *UserAnonymizationMFAMaterialWorker
	if _, err := worker.Complete(t.Context(), kernel.UserAnonymizeCascadeScope{}); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a nil worker completed", err)
	}
	if _, err := worker.ApplyToOwner(t.Context(), kernel.UserAnonymizeCascadeScope{}); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a nil worker applied", err)
	}
}
