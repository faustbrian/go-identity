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

func TestPasswordOTPCompletionTransportIsExplicit(t *testing.T) {
	bearerOTP := func() StoreConfiguration {
		c := bearerPasswordTOTPStore()
		c.PasswordSignin.OTP = &PasswordOTPConfiguration{}
		return c
	}
	if bearer, err := passwordOTPCompletionBearer(bearerOTP()); err != nil || !bearer {
		t.Fatal("bearer sign-in did not select bearer OTP completion", err)
	}
	// Past the transport gate a bearer OTP graph reaches its other owners.
	if _, err := composePasswordOTP(bearerOTP(), ReferenceDependencies{}, nil, risk.Evaluator{}); refusedField(t, err) != "reference_password_otp" {
		t.Fatal("bearer OTP completion stopped at the transport gate", err)
	}
	cookie := bearerOTP()
	cookie.PasswordSignin.Native.Transport = password.CookieSignin
	cookie.HTTPMFA = &HTTPMFAConfiguration{PasswordOTPVerify: true, PasswordOTPSend: true}
	if bearer, err := passwordOTPCompletionBearer(cookie); err != nil || bearer {
		t.Fatal("cookie sign-in did not select cookie OTP completion", err)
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
		"phone primary":        func(c *StoreConfiguration) { c.PasswordSignin.Native.Phone = &phone.NumberPolicy{} },
		"HTTP password signin": func(c *StoreConfiguration) { c.HTTPPasswordSignin = &HTTPPasswordSigninConfiguration{} },
		"HTTP OTP verify":      func(c *StoreConfiguration) { c.HTTPMFA = &HTTPMFAConfiguration{PasswordOTPVerify: true} },
		"HTTP OTP send":        func(c *StoreConfiguration) { c.HTTPMFA = &HTTPMFAConfiguration{PasswordOTPSend: true} },
	} {
		c := bearerOTP()
		mutate(&c)
		if _, err := composePasswordOTP(c, ReferenceDependencies{}, nil, risk.Evaluator{}); refusedField(t, err) != "reference_password_otp_transport" {
			t.Fatal("bearer OTP completion refusal for another reason", name, err)
		}
	}
}

func TestPasswordOTPCompletionIssuerFollowsTransport(t *testing.T) {
	csrf, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newPasswordOTPCompletionIssuer(&passwordOTPCompletionDelivery{}, PasswordOTPLoginCompletionConfig{BearerSessions: true, CSRF: csrf}); err == nil {
		t.Fatal("bearer OTP completion accepted a CSRF key")
	}
}

func TestPasswordSecurityKeyCompletionTransportIsExplicit(t *testing.T) {
	if bearer, err := passwordSecurityKeyCompletionBearer(bearerPasswordTOTPStore()); err != nil || !bearer {
		t.Fatal("bearer sign-in did not select bearer security-key completion", err)
	}
	cookie := bearerPasswordTOTPStore()
	cookie.PasswordSignin.Native.Transport = password.CookieSignin
	cookie.HTTPMFA = &HTTPMFAConfiguration{PasswordSecurityKeyOptions: true, PasswordSecurityKeyVerify: true}
	if bearer, err := passwordSecurityKeyCompletionBearer(cookie); err != nil || bearer {
		t.Fatal("cookie sign-in did not select cookie security-key completion", err)
	}
	csrf, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*StoreConfiguration){
		"unknown transport":    func(c *StoreConfiguration) { c.PasswordSignin.Native.Transport = password.SigninTransport(99) },
		"CSRF key":             func(c *StoreConfiguration) { c.PasswordSignin.Native.CSRFKey = csrf },
		"phone primary":        func(c *StoreConfiguration) { c.PasswordSignin.Native.Phone = &phone.NumberPolicy{} },
		"HTTP password signin": func(c *StoreConfiguration) { c.HTTPPasswordSignin = &HTTPPasswordSigninConfiguration{} },
		"HTTP options":         func(c *StoreConfiguration) { c.HTTPMFA = &HTTPMFAConfiguration{PasswordSecurityKeyOptions: true} },
		"HTTP verify":          func(c *StoreConfiguration) { c.HTTPMFA = &HTTPMFAConfiguration{PasswordSecurityKeyVerify: true} },
	} {
		c := bearerPasswordTOTPStore()
		mutate(&c)
		if _, err := passwordSecurityKeyCompletionBearer(c); refusedField(t, err) != "reference_security_key_completion_transport" {
			t.Fatal("bearer security-key completion refusal for another reason", name, err)
		}
	}
	if _, err := newSecurityKeyCompletionIssuer(&securityKeyCompletionDelivery{}, passwordpg.SigninConfig{CSRFKey: csrf}, true); err == nil {
		t.Fatal("bearer security-key completion accepted a CSRF key")
	}
}

// Bearer completion has no HTTP form: every password MFA route is refused
// for a bearer sign-in graph.
func TestBearerPasswordMFARoutesHaveNoHTTPForm(t *testing.T) {
	for name, route := range map[string]func(*HTTPMFAConfiguration){
		"TOTP verify":          func(h *HTTPMFAConfiguration) { h.PasswordTOTPVerify = true },
		"username TOTP verify": func(h *HTTPMFAConfiguration) { h.UsernameTOTPVerify = true },
		"phone TOTP verify":    func(h *HTTPMFAConfiguration) { h.PhonePasswordTOTPVerify = true },
		"recovery use":         func(h *HTTPMFAConfiguration) { h.PasswordRecoveryUse = true },
		"OTP verify":           func(h *HTTPMFAConfiguration) { h.PasswordOTPVerify = true },
		"OTP send":             func(h *HTTPMFAConfiguration) { h.PasswordOTPSend = true },
		"security-key options": func(h *HTTPMFAConfiguration) { h.PasswordSecurityKeyOptions = true },
		"security-key verify":  func(h *HTTPMFAConfiguration) { h.PasswordSecurityKeyVerify = true },
	} {
		c := bearerPasswordTOTPStore()
		c.HTTPMFA = &HTTPMFAConfiguration{}
		route(c.HTTPMFA)
		if _, err := composeMFAHTTP(c, nil, nil); refusedField(t, err) != "reference_http_mfa_transport" {
			t.Fatal("a bearer graph composed a password MFA HTTP route", name, err)
		}
		c.PasswordSignin.Native.Transport = password.CookieSignin
		if _, err := composeMFAHTTP(c, nil, nil); refusedField(t, err) != "reference_http_mfa" {
			t.Fatal("a cookie graph refused a password MFA HTTP route for its transport", name, err)
		}
	}
}
