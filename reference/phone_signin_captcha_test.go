package reference

import (
	"context"
	"testing"

	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/phone"
)

func TestPhoneSigninCaptchaSelectionRejectsOtherAuthenticationProfiles(t *testing.T) {
	numbers, err := phone.NewNumberPolicy(phone.NumberPolicySpec{
		Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	config := func() StoreConfiguration {
		return StoreConfiguration{
			PhoneSignin: &PhoneSigninConfiguration{Policy: numbers},
			PasswordSignin: &PasswordSigninConfiguration{
				Native: passwordpg.SigninConfig{Transport: password.CookieSignin}, PreAuth: &PasswordPreAuthConfiguration{},
			},
			Session: &SessionConfiguration{},
		}
	}
	if err := validatePhoneSigninCaptchaSelection(config()); err != nil {
		t.Fatal("explicit single-factor phone selection was rejected", err)
	}
	// A CAPTCHA-verified phone attempt may complete with a remembered device.
	withDevice := config()
	withDevice.PhoneSignin.TrustedDeviceUse = &PasswordTrustedDeviceUseConfiguration{}
	if err := validatePhoneSigninCaptchaSelection(withDevice); err != nil {
		t.Fatal("phone CAPTCHA with remembered-device sign-in was rejected", err)
	}
	// A CAPTCHA-verified phone attempt may continue to phone MFA.
	withMFA := config()
	withMFA.PhoneSignin.TOTP = &PhoneTOTPConfiguration{}
	if err := validatePhoneSigninCaptchaSelection(withMFA); err != nil {
		t.Fatal("phone CAPTCHA with phone MFA was rejected", err)
	}
	for _, tt := range []struct {
		name string
		edit func(*StoreConfiguration)
	}{
		{"unselected", func(c *StoreConfiguration) { c.PhoneSignin = nil }},
		{"missing original phone policy", func(c *StoreConfiguration) { c.PhoneSignin.Policy = nil }},
		{"missing original preauth", func(c *StoreConfiguration) { c.PasswordSignin.PreAuth = nil }},
		{"bearer", func(c *StoreConfiguration) { c.PasswordSignin.Native.Transport = password.BearerSignin }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := config()
			tt.edit(&c)
			if err := validatePhoneSigninCaptchaSelection(c); err == nil {
				t.Fatal("unsupported configuration selected native phone CAPTCHA")
			}
		})
	}
}

func TestPhoneSigninCaptchaHandleRequiresExplicitSelectionAndLiveGraph(t *testing.T) {
	type captchaSignin interface {
		SigninWithCaptcha(context.Context, password.SigninRequest, []byte) (password.SigninResult, error)
	}
	native := &phoneSigninState{owner: &passwordpg.SigninService{}}
	s := &storeState{features: &featureState{composed: true, phoneSignin: native}}
	f := FeatureSet{state: s}
	ordinary, err := f.PhoneSignin()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ordinary.(captchaSignin); ok {
		t.Fatal("unselected phone graph exposed CAPTCHA capability")
	}
	native.captcha = true
	selected, err := f.PhoneSignin()
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := selected.(captchaSignin)
	if !ok {
		t.Fatal("selected phone graph omitted its guarded CAPTCHA owner")
	}
	if _, err := owner.SigninWithCaptcha(t.Context(), password.SigninRequest{}, []byte("synthetic")); err == nil || s.active != 0 {
		t.Fatal("uninitialized CAPTCHA handle entered the native workflow")
	}
}
