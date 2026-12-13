package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
)

func TestMFAReplacementOutputCleanupRequiresSelectedOwners(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*StoreConfiguration)
		selection MFAReplacementOutputCleanupConfiguration
	}{
		{
			name: "missing TOTP replacement history",
			configure: func(c *StoreConfiguration) {
				c.MFAEnrollment.FactorManagement = nil
			},
			selection: MFAReplacementOutputCleanupConfiguration{Enable: true},
		},
		{
			name: "missing OTP replacement history",
			configure: func(c *StoreConfiguration) {
				c.MFAOTPEnrollment.ActiveStepUp.FactorManagement = nil
			},
			selection: MFAReplacementOutputCleanupConfiguration{UseInstalledOutputHistory: true},
		},
		{
			name: "enabled with only retained material history",
			configure: func(c *StoreConfiguration) {
				c.UserAnonymization.EnableMFAMaterialCleanup = false
				c.UserAnonymization.RetainMFAMaterialCleanupHistory = true
			},
			selection: MFAReplacementOutputCleanupConfiguration{Enable: true},
		},
		{
			name: "no material cleanup history",
			configure: func(c *StoreConfiguration) {
				c.UserAnonymization.EnableMFAMaterialCleanup = false
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			management := &mfapg.FactorUpdateConfig{Replacement: &mfapg.TOTPReplacementConfig{}}
			c := StoreConfiguration{
				UserAnonymization: &UserAnonymizationConfiguration{EnableMFAMaterialCleanup: true},
				MFAEnrollment: &MFAEnrollmentConfiguration{
					ActiveStepUp: &mfapg.TOTPActiveStepUpConfig{}, FactorManagement: management,
				},
				MFAOTPEnrollment: &MFAOTPEnrollmentConfiguration{
					ActiveStepUp: &MFAOTPActiveStepUpConfiguration{FactorManagement: management},
				},
			}
			tt.configure(&c)
			stores, err := ComposeStoresWithMFAReplacementOutputCleanup(c, ReferenceDependencies{}, tt.selection)
			input, invalid := errors.AsType[identity.InvalidInputError](err)
			if stores.state != nil || !invalid || input.Field != "reference_user_anonymization_mfa_replacement_outputs" {
				t.Fatal("invalid replacement-output selection reached the composition boundary", err)
			}
		})
	}
}
