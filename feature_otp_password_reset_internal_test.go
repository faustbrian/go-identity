package identity

import (
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestOTPPasswordResetMixedCustodyDeniesEveryPartialProjection(t *testing.T) {
	for name, mix := range map[string]func(*featureCommandState){
		"code":    func(f *featureCommandState) { f.code = &authproof.OneTimeCode{} },
		"cookie":  func(f *featureCommandState) { f.preAuthCookie = &auth.BearerCredential{} },
		"session": func(f *featureCommandState) { f.sessionToken = &auth.BearerCredential{} },
		"hash":    func(f *featureCommandState) { f.passwordHash = func() string { return "hash" } },
		"link reset": func(f *featureCommandState) {
			f.passwordReset = func() (string, capability.Proof) { return "", capability.Proof{} }
		},
		"link reset input": func(f *featureCommandState) {
			f.passwordResetInput = func() (primitive.Secret, capability.Proof) { return primitive.Secret{}, capability.Proof{} }
		},
		"phone reset": func(f *featureCommandState) {
			f.phonePasswordReset = func() phonePasswordResetCommandState { return phonePasswordResetCommandState{} }
		},
		"first set": func(f *featureCommandState) {
			f.passwordFirstSet = func() passwordFirstSetCommandState { return passwordFirstSetCommandState{} }
		},
		"SAML": func(f *featureCommandState) {
			f.samlIDPConfirmation = func() samlIDPConfirmationCommandState { return samlIDPConfirmationCommandState{} }
		},
		"OAuth": func(f *featureCommandState) {
			f.oauthReauthentication = func() oauthReauthenticationCommandState { return oauthReauthenticationCommandState{} }
		},
		"required password change": func(f *featureCommandState) {
			f.requiredPasswordChange = func() requiredPasswordChangeCommandState { return requiredPasswordChangeCommandState{input: true} }
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &featureCommandState{spec: FeatureCommandSpec{Operation: OTPPasswordResetOperation()}, otpPasswordReset: func() otpPasswordResetCommandState { return otpPasswordResetGeneratedState{} }}
			mix(f)
			c := Command{feature: f}
			if _, ok := c.OTPPasswordResetFeature(); ok {
				t.Fatal("mixed reset projected")
			}
			if _, _, _, _, ok := c.OTPPasswordResetCustody(); ok {
				t.Fatal("mixed reset borrowed")
			}
			if _, ok := c.Feature(); ok {
				t.Fatal("mixed legacy projected")
			}
			if _, ok := c.PhonePasswordResetFeature(); ok {
				t.Fatal("mixed phone projected")
			}
			if _, ok := c.PasswordFirstSetFeature(); ok {
				t.Fatal("mixed first set projected")
			}
		})
	}
}

func TestOTPPasswordResetCannotMixWithRequiredPasswordChangeInEitherDirection(t *testing.T) {
	forced := Command{feature: &featureCommandState{
		spec: FeatureCommandSpec{Operation: RequiredPasswordChangeOperation()},
		requiredPasswordChange: func() requiredPasswordChangeCommandState {
			return requiredPasswordChangeCommandState{input: true}
		},
	}}
	if _, ok := forced.RequiredPasswordChangeInputFeature(); !ok {
		t.Fatal("control required-password-change input projection is unavailable")
	}
	forced.feature.otpPasswordReset = func() otpPasswordResetCommandState { return otpPasswordResetInputState{} }
	if _, ok := forced.RequiredPasswordChangeInputFeature(); ok {
		t.Fatal("required-password-change input exposed mixed OTP custody")
	}
	if _, _, _, ok := forced.RequiredPasswordChangeInputCustody(); ok {
		t.Fatal("required-password-change input borrowed mixed OTP custody")
	}
	if _, ok := forced.OTPPasswordResetInputFeature(); ok {
		t.Fatal("forced-change descriptor exposed an OTP input projection")
	}

	otpCommand := Command{feature: &featureCommandState{
		spec:             FeatureCommandSpec{Operation: OTPPasswordResetOperation()},
		otpPasswordReset: func() otpPasswordResetCommandState { return otpPasswordResetInputState{} },
	}}
	if _, ok := otpCommand.OTPPasswordResetInputFeature(); !ok {
		t.Fatal("control OTP-reset input projection is unavailable")
	}
	otpCommand.feature.requiredPasswordChange = func() requiredPasswordChangeCommandState { return requiredPasswordChangeCommandState{input: true} }
	if _, ok := otpCommand.OTPPasswordResetInputFeature(); ok {
		t.Fatal("OTP-reset input exposed mixed required-password-change custody")
	}
	if _, _, _, _, ok := otpCommand.OTPPasswordResetInputCustody(); ok {
		t.Fatal("OTP-reset input borrowed mixed required-password-change custody")
	}
	if _, ok := otpCommand.RequiredPasswordChangeInputFeature(); ok {
		t.Fatal("OTP descriptor exposed a forced-change input projection")
	}
}
