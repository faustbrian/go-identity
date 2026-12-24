package reference

import (
	"testing"

	passwordpg "github.com/faustbrian/go-identity/password/postgres"
)

func TestPasswordSigninSecurityKeyRequiresSecurityKeyStorage(t *testing.T) {
	selected := StoreConfiguration{PasswordSignin: &PasswordSigninConfiguration{MFA: &passwordpg.MFAChallengeConfig{AllowedMethods: []string{"totp", "security-key"}}}}
	if err := validatePasswordSigninSecurityKeySelection(selected); err == nil {
		t.Fatal("security-key sign-in selected without security-key storage")
	}
	selected.SecurityKeys = &SecurityKeyConfiguration{PolicyID: "keys", PolicyVersion: 1}
	if err := validatePasswordSigninSecurityKeySelection(selected); err == nil {
		t.Fatal("security-key sign-in selected without assertion and completion")
	}
	selected.SecurityKeys.Assertion = &SecurityKeyAssertionConfiguration{}
	if err := validatePasswordSigninSecurityKeySelection(selected); err == nil {
		t.Fatal("security-key sign-in selected without completion")
	}
	selected.SecurityKeys.Completion = &SecurityKeyCompletionConfiguration{}
	if err := validatePasswordSigninSecurityKeySelection(selected); err != nil {
		t.Fatal("security-key sign-in refused with every owner selected", err)
	}
	other := StoreConfiguration{PasswordSignin: &PasswordSigninConfiguration{MFA: &passwordpg.MFAChallengeConfig{AllowedMethods: []string{"totp"}}}}
	if err := validatePasswordSigninSecurityKeySelection(other); err != nil {
		t.Fatal("TOTP sign-in required security-key storage", err)
	}
}
