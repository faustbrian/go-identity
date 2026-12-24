package passwordpostgres

import (
	"reflect"
	"testing"
)

func TestMFACompletionMethodSelectionIsClosedAndOwned(t *testing.T) {
	methods, err := freezeMFACompletionMethods(nil)
	if err != nil || !reflect.DeepEqual(methods, []string{"totp"}) {
		t.Fatal("default method changed", err)
	}
	input := []string{"totp", "recovery-code"}
	methods, err = freezeMFACompletionMethods(input)
	if err != nil || !reflect.DeepEqual(methods, []string{"recovery-code", "totp"}) {
		t.Fatal("explicit recovery selection lost", err)
	}
	input[0] = "otp"
	if !reflect.DeepEqual(methods, []string{"recovery-code", "totp"}) {
		t.Fatal("caller mutated selected methods")
	}
	for _, selected := range [][]string{{"otp"}, {"otp", "recovery-code"}, {"totp", "otp"}, {"totp", "otp", "recovery-code"}} {
		methods, err := freezeMFACompletionMethods(selected)
		if err != nil || len(methods) != len(selected) {
			t.Fatal("explicit OTP selection denied", err)
		}
		selected[0] = "security-key"
		for _, method := range methods {
			if method == "security-key" {
				t.Fatal("caller mutated selected OTP methods")
			}
		}
	}
	for _, selected := range [][]string{{"security-key"}, {"otp", "security-key"}, {"recovery-code", "security-key"}, {"totp", "otp", "recovery-code", "security-key"}} {
		if methods, err := freezeMFACompletionMethods(selected); err != nil || len(methods) != len(selected) {
			t.Fatal("explicit security-key selection denied", selected, err)
		}
	}
	for _, bad := range [][]string{{"recovery-code"}, {"totp", "totp"}, {"otp", "otp"}, {"security-key", "security-key"}, {"passkey"}, {""}, {"totp", "recovery-code", "totp"}, {"totp", "otp", "recovery-code", "otp"}, {"totp", "otp", "recovery-code", "security-key", "passkey"}} {
		if methods, err := freezeMFACompletionMethods(bad); err == nil || methods != nil {
			t.Fatal("unsupported method selected")
		}
	}
}

func TestSecurityKeySelectionRequiresTwoAttempts(t *testing.T) {
	for attempts, allowed := range map[uint32]bool{0: false, 1: false, 2: true, 3: true} {
		if err := requireSecurityKeyAttempts([]string{"otp", "security-key"}, attempts); (err == nil) != allowed {
			t.Fatal("security-key attempt floor", attempts, err)
		}
	}
	if err := requireSecurityKeyAttempts([]string{"totp"}, 1); err != nil {
		t.Fatal("attempt floor applied without security-key", err)
	}
}
