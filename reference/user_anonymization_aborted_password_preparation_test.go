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

// Any composed reset completion retains its declaration, with or without
// anonymization, so the reconcilers can roll back one lost before its plan.
func TestResetCompletionsImplyRetainedDeclarations(t *testing.T) {
	anonymization := &UserAnonymizationConfiguration{}
	for name, row := range map[string]struct {
		config StoreConfiguration
		want   bool
	}{
		"anonymization alone":      {StoreConfiguration{UserAnonymization: anonymization}, false},
		"admin password set alone": {StoreConfiguration{AdminPasswordSet: &AdminPasswordSetConfiguration{}}, false},
		"password reset alone":     {StoreConfiguration{PasswordReset: &PasswordResetConfiguration{}}, true},
		"email OTP reset alone":    {StoreConfiguration{EmailOTPReset: &EmailOTPResetConfiguration{}}, true},
		"phone password reset":     {StoreConfiguration{PhonePasswordReset: &PhonePasswordResetConfiguration{}}, true},
		"reset with anonymization": {StoreConfiguration{UserAnonymization: anonymization, PasswordReset: &PasswordResetConfiguration{}}, true},
	} {
		if got := row.config.retainResetCompletionDeclarations(); got != row.want {
			t.Error(name, got)
		}
	}
}
