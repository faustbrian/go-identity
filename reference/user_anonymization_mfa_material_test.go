package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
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
