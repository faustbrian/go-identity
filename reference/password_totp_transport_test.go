package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	magicpg "github.com/faustbrian/go-identity/magiclink/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func bearerPasswordTOTPStore() StoreConfiguration {
	return StoreConfiguration{PasswordSignin: &PasswordSigninConfiguration{
		Native: passwordpg.SigninConfig{Transport: password.BearerSignin},
		MFA:    &passwordpg.MFAChallengeConfig{},
		TOTP:   &PasswordTOTPConfiguration{},
	}}
}

func refusedField(t *testing.T, err error) string {
	t.Helper()
	invalid, ok := errors.AsType[identity.InvalidInputError](err)
	if !ok {
		t.Fatal("refusal is not invalid input", err)
	}
	return invalid.Field
}

func TestPasswordTOTPCompletionTransportIsExplicit(t *testing.T) {
	if bearer, err := passwordTOTPCompletionBearer(bearerPasswordTOTPStore()); err != nil || !bearer {
		t.Fatal("bearer sign-in did not select bearer completion", err)
	}
	cookie := bearerPasswordTOTPStore()
	cookie.PasswordSignin.Native.Transport = password.CookieSignin
	if bearer, err := passwordTOTPCompletionBearer(cookie); err != nil || bearer {
		t.Fatal("cookie sign-in did not select cookie completion", err)
	}
	csrf, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*StoreConfiguration){
		"unknown transport": func(c *StoreConfiguration) { c.PasswordSignin.Native.Transport = password.SigninTransport(99) },
		"CSRF key":          func(c *StoreConfiguration) { c.PasswordSignin.Native.CSRFKey = csrf },
		"trusted device": func(c *StoreConfiguration) {
			c.PasswordSignin.TrustedDevice = &PasswordTOTPTrustedDeviceConfiguration{}
		},
		"trusted-device use": func(c *StoreConfiguration) {
			c.PasswordSignin.TrustedDeviceUse = &PasswordTrustedDeviceUseConfiguration{}
		},
		"phone primary":        func(c *StoreConfiguration) { c.PasswordSignin.Native.Phone = &phone.NumberPolicy{} },
		"HTTP password signin": func(c *StoreConfiguration) { c.HTTPPasswordSignin = &HTTPPasswordSigninConfiguration{} },
	} {
		c := bearerPasswordTOTPStore()
		mutate(&c)
		_, err := composePasswordTOTP(c, ReferenceDependencies{}, nil, risk.Evaluator{})
		if refusedField(t, err) != "reference_password_totp_transport" {
			t.Fatal("bearer TOTP completion refusal for another reason", name, err)
		}
	}
	otp := bearerPasswordTOTPStore()
	otp.PasswordSignin.OTP = &PasswordOTPConfiguration{}
	if _, err := composePasswordOTP(otp, ReferenceDependencies{}, nil, risk.Evaluator{}); refusedField(t, err) != "reference_password_otp_transport" {
		t.Fatal("bearer graph composed the cookie-only OTP completion", err)
	}
	recovery := bearerPasswordTOTPStore()
	recovery.PasswordSignin.Recovery = &PasswordRecoveryConfiguration{}
	if _, err := composePasswordRecovery(recovery, ReferenceDependencies{}, nil, risk.Evaluator{}); refusedField(t, err) != "reference_password_recovery_transport" {
		t.Fatal("bearer graph composed the cookie-only recovery completion", err)
	}
}

func TestBearerTOTPSessionsRequireThePasswordPrimary(t *testing.T) {
	config := MagicLinkTOTPCompletionConfig{BearerSessions: true}
	if _, err := newNativeMFAServiceOrigin(nil, &magicpg.RequestService{}, nil, nil, nil, nil, config, sessionpg.IdentifierAdmissionConfig{}, sessionpg.MFAPasskeySessionAdmission{}, nil, nil, false); refusedField(t, err) != "reference_mfa_totp_bearer_primary" {
		t.Fatal("bearer sessions selected for a magic-link primary", err)
	}
	if _, err := newNativeMFAServiceOrigin(nil, nil, &passwordpg.SigninService{}, nil, nil, nil, config, sessionpg.IdentifierAdmissionConfig{}, sessionpg.MFAPasskeySessionAdmission{}, nil, nil, true); refusedField(t, err) != "reference_mfa_totp_bearer_primary" {
		t.Fatal("bearer sessions selected for the phone/password profile", err)
	}
	if _, err := newNativeMFAServiceOrigin(nil, nil, &passwordpg.SigninService{}, nil, nil, nil, config, sessionpg.IdentifierAdmissionConfig{}, sessionpg.MFAPasskeySessionAdmission{}, nil, map[uint32][32]byte{1: {}}, false); refusedField(t, err) != "reference_mfa_totp_bearer_primary" {
		t.Fatal("bearer sessions selected for recovery-code completion", err)
	}
}
