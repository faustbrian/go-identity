package reference

import "testing"

func TestOneTapSignupRejectsNonAssertionSelection(t *testing.T) {
	c := StoreConfiguration{OneTap: &OneTapConfiguration{Signup: &OneTapSignupConfiguration{PolicyVersion: 1}}, OTP: &OTPSendConfiguration{}, PasswordSignup: &PasswordSignupConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}, Session: &SessionConfiguration{}}
	if err := validateOneTapSelection(c); err == nil {
		t.Fatal("ordinary Google One Tap selected first-account creation")
	}
	c.OneTap.DirectAssertion = true
	if err := validateOneTapSelection(c); err == nil {
		t.Fatal("signup without native completion disappeared into start-only graph")
	}
}
