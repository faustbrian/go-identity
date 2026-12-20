package reference

import "testing"

func TestOTPSigninCaptchaRequiresExplicitNativeSelection(t *testing.T) {
	if _, err := ComposeStoresWithOTPSigninCaptcha(StoreConfiguration{}, ReferenceDependencies{}, OTPSigninCaptchaConfiguration{}); err == nil {
		t.Fatal("unselected OTP signin enabled CAPTCHA")
	}
	if _, err := (FeatureSet{}).OTPSigninCaptcha(); err == nil {
		t.Fatal("unselected graph exposed CAPTCHA signin")
	}
}
