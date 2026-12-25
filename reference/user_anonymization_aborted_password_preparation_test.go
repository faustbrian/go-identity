package reference

import "testing"

// The password consumer cannot settle while aborted completion preparation
// is retained, so the erasure follows from the composition, never a flag.
func TestUserAnonymizationImpliesAbortedPasswordPreparationErasure(t *testing.T) {
	anonymization := &UserAnonymizationConfiguration{}
	for name, row := range map[string]struct {
		config StoreConfiguration
		want   bool
	}{
		"anonymization alone":       {StoreConfiguration{UserAnonymization: anonymization}, false},
		"password reset alone":      {StoreConfiguration{PasswordReset: &PasswordResetConfiguration{}}, false},
		"with password reset":       {StoreConfiguration{UserAnonymization: anonymization, PasswordReset: &PasswordResetConfiguration{}}, true},
		"with email OTP reset":      {StoreConfiguration{UserAnonymization: anonymization, EmailOTPReset: &EmailOTPResetConfiguration{}}, true},
		"with phone password reset": {StoreConfiguration{UserAnonymization: anonymization, PhonePasswordReset: &PhonePasswordResetConfiguration{}}, true},
		"with admin password set":   {StoreConfiguration{UserAnonymization: anonymization, AdminPasswordSet: &AdminPasswordSetConfiguration{}}, true},
	} {
		if got := row.config.eraseAbortedPasswordPreparations(); got != row.want {
			t.Error(name, got)
		}
	}
}
