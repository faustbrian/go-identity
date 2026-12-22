package postgres

import "testing"

func TestPhoneMFASigninRequiresExplicitNativeComposition(t *testing.T) {
	if service, err := NewPhoneMFASigninService(nil, PhoneSigninConfig{}, PhoneMFAChallengeConfig{}, nil); err == nil || service != nil {
		t.Fatal("zero configuration selected phone-MFA continuation")
	}
}
